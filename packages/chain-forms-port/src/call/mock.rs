//! Reusable `test-support` `Option`-override builders and standalone function mocks for [`super`] family-call and contract-runner types.

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsIdentifier, EVM_CHAIN_FORMS_DECLARATION,
};
use crate::port::{
    AssembleSignedIntentOutputOverrides, ChainFormsInput, ChainFormsInvocationEnvelope,
    ChainFormsOperationParams, ChainFormsOutput, ChainFormsPortReturn, DerivePrincipalInput,
    DerivePrincipalOutputOverrides, DerivePrincipalParamsOverrides,
    EncodeStatementTranscriptOutputOverrides, EncodeUnsignedIntentTranscriptOutputOverrides,
    EvmPrincipalBindingInputOverrides, ExtractSignedIntentTranscriptOutputOverrides,
    IChainFormsPort, PqPrincipalBindingInputOverrides, build_assemble_signed_intent_output,
    build_derive_principal_output, build_derive_principal_params,
    build_encode_statement_transcript_output, build_encode_unsigned_intent_transcript_output,
    build_evm_principal_binding_input, build_extract_signed_intent_transcript_output,
    build_pq_principal_binding_input,
};

use super::interface::{ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload};
use super::interface_contract::{
    ChainFormsConsumerContractCheck, ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractParams, ChainFormsConsumerContractPayload,
    ChainFormsConsumerContractReturn, ChainFormsConsumerContractSuccessReturn,
    ChainFormsConsumerRegressionCase, ChainFormsProducerContractCheck,
    ChainFormsProducerContractDeps, ChainFormsProducerContractParams,
    ChainFormsProducerContractPayload, ChainFormsProducerContractReturn,
    ChainFormsProducerContractSuccessReturn, ChainFormsProducerRegressionCase,
};

const DEFAULT_CONTRACT_PROPTEST_CASES: u32 = 4;
const DEFAULT_CONTRACT_SEED_BYTE: u8 = 0x5C;
const DEFAULT_CONTRACT_CASES_VERIFIED: usize = 5;

const fn operation_params_chain(params: &ChainFormsOperationParams) -> ChainFormsIdentifier {
    match params {
        ChainFormsOperationParams::DerivePrincipal(op) => op.plan_params.expected_chain_forms,
        ChainFormsOperationParams::EncodeStatementTranscript(op) => {
            op.plan_params.expected_chain_forms
        }
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op) => {
            op.plan_params.expected_chain_forms
        }
        ChainFormsOperationParams::AssembleSignedIntent(op) => op.plan_params.expected_chain_forms,
        ChainFormsOperationParams::ExtractSignedIntentTranscript(op) => {
            op.plan_params.expected_chain_forms
        }
    }
}

/// Handed-collaborator override struct for [`build_chain_forms_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsCallDepsOverrides {}

/// Builds [`ChainFormsCallDeps`] from handed `members` ahead of `_overrides`.
#[must_use]
pub fn build_chain_forms_call_deps(
    members: BTreeMap<ChainFormsIdentifier, Arc<dyn IChainFormsPort>>,
    _overrides: ChainFormsCallDepsOverrides,
) -> ChainFormsCallDeps {
    ChainFormsCallDeps { members }
}

/// Optional field overrides for [`build_chain_forms_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsCallParamsOverrides {
    /// Optional replacement [`ChainFormsIdentifier`].
    pub identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement [`ChainFormsOperationParams`].
    pub operation_params: Option<ChainFormsOperationParams>,
}

/// Builds valid [`ChainFormsCallParams`], aligning unspecified fields with `identifier` or `operation_params` (`Evm` `DerivePrincipal` by default).
#[must_use]
pub fn build_chain_forms_call_params(
    overrides: ChainFormsCallParamsOverrides,
) -> ChainFormsCallParams {
    let identifier = overrides
        .identifier
        .or_else(|| {
            overrides
                .operation_params
                .as_ref()
                .map(operation_params_chain)
        })
        .unwrap_or(ChainFormsIdentifier::Evm);
    ChainFormsCallParams {
        identifier,
        operation_params: overrides.operation_params.unwrap_or_else(|| {
            ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
                DerivePrincipalParamsOverrides {
                    expected_identity_form: Some(identifier.identity_form()),
                    ..DerivePrincipalParamsOverrides::default()
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_chain_forms_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`ChainFormsInvocationEnvelope`].
    pub envelope: Option<ChainFormsInvocationEnvelope>,
}

/// Builds a valid move-only [`ChainFormsCallPayload`] defaulting to `Fresh(DerivePrincipal(EvmAccount(...)))`.
#[must_use]
pub fn build_chain_forms_call_payload(
    overrides: ChainFormsCallPayloadOverrides,
) -> ChainFormsCallPayload {
    ChainFormsCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            ChainFormsInvocationEnvelope::Fresh(ChainFormsInput::DerivePrincipal(
                DerivePrincipalInput::EvmAccount(build_evm_principal_binding_input(
                    EvmPrincipalBindingInputOverrides::default(),
                )),
            ))
        }),
    }
}

/// Standalone function mock matching [`super::CallChainFormsFn`] with zero extra parameters and zero hidden call-recording state.
pub fn mock_call_chain_forms(
    _deps: &ChainFormsCallDeps,
    params: ChainFormsCallParams,
    _payload: ChainFormsCallPayload,
) -> ChainFormsPortReturn {
    let id = params.identifier;
    match params.operation_params {
        ChainFormsOperationParams::DerivePrincipal(_) => Ok(ChainFormsOutput::DerivePrincipal(
            build_derive_principal_output(DerivePrincipalOutputOverrides {
                identity_form: Some(id.identity_form()),
                word_layout: Some(id.word_layout()),
                ..DerivePrincipalOutputOverrides::default()
            }),
        )),
        ChainFormsOperationParams::EncodeStatementTranscript(op) => {
            let transcript_form = if op.expected_transcript_form.chain_forms_identifier() == id {
                op.expected_transcript_form
            } else {
                crate::declaration::ChainStatementTranscriptFormDescriptor::Delivery(match id {
                    ChainFormsIdentifier::Evm => {
                        crate::declaration::ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
                    }
                    ChainFormsIdentifier::Pq => {
                        crate::declaration::ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22
                    }
                })
            };
            Ok(ChainFormsOutput::EncodeStatementTranscript(
                build_encode_statement_transcript_output(
                    EncodeStatementTranscriptOutputOverrides {
                        transcript_form: Some(transcript_form),
                        word_layout: Some(id.word_layout()),
                        ..EncodeStatementTranscriptOutputOverrides::default()
                    },
                ),
            ))
        }
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(_) => {
            Ok(ChainFormsOutput::EncodeUnsignedIntentTranscript(
                build_encode_unsigned_intent_transcript_output(
                    EncodeUnsignedIntentTranscriptOutputOverrides {
                        intent_transcript_form: Some(id.intent_transcript_form()),
                        word_layout: Some(id.word_layout()),
                        caip2_namespace: Some(id.caip2_namespace()),
                        ..EncodeUnsignedIntentTranscriptOutputOverrides::default()
                    },
                ),
            ))
        }
        ChainFormsOperationParams::AssembleSignedIntent(_) => {
            Ok(ChainFormsOutput::AssembleSignedIntent(
                build_assemble_signed_intent_output(AssembleSignedIntentOutputOverrides {
                    signed_intent_form: Some(id.signed_intent_form()),
                    ..AssembleSignedIntentOutputOverrides::default()
                }),
            ))
        }
        ChainFormsOperationParams::ExtractSignedIntentTranscript(_) => {
            Ok(ChainFormsOutput::ExtractSignedIntentTranscript(
                build_extract_signed_intent_transcript_output(
                    ExtractSignedIntentTranscriptOutputOverrides {
                        intent_transcript_form: Some(id.intent_transcript_form()),
                        word_layout: Some(id.word_layout()),
                        ..ExtractSignedIntentTranscriptOutputOverrides::default()
                    },
                ),
            ))
        }
    }
}

fn default_input_for_chain(identifier: ChainFormsIdentifier) -> ChainFormsInput {
    match identifier {
        ChainFormsIdentifier::Evm => {
            ChainFormsInput::DerivePrincipal(DerivePrincipalInput::EvmAccount(
                build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default()),
            ))
        }
        ChainFormsIdentifier::Pq => {
            ChainFormsInput::DerivePrincipal(DerivePrincipalInput::PqNativePrincipal(
                build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default()),
            ))
        }
    }
}

/// Optional field overrides for [`build_chain_forms_producer_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsProducerRegressionCaseOverrides {
    /// Optional replacement [`ChainFormsProducerContractCheck`].
    pub check: Option<ChainFormsProducerContractCheck>,
    /// Optional replacement [`ChainFormsOperationParams`].
    pub operation_params: Option<ChainFormsOperationParams>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`ChainFormsInput`].
    pub input: Option<ChainFormsInput>,
}

/// Builds a valid move-only [`ChainFormsProducerRegressionCase`] defaulting to `PrincipalDerivation`.
#[must_use]
pub fn build_chain_forms_producer_regression_case(
    overrides: ChainFormsProducerRegressionCaseOverrides,
) -> ChainFormsProducerRegressionCase {
    let operation_params = overrides.operation_params.unwrap_or_else(|| {
        ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
            DerivePrincipalParamsOverrides::default(),
        ))
    });
    let chain = operation_params_chain(&operation_params);
    ChainFormsProducerRegressionCase {
        check: overrides
            .check
            .unwrap_or(ChainFormsProducerContractCheck::PrincipalDerivation),
        operation_params,
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input: overrides
            .input
            .unwrap_or_else(|| default_input_for_chain(chain)),
    }
}

/// Handed-collaborator override struct for [`build_chain_forms_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsProducerContractDepsOverrides {}

/// Builds [`ChainFormsProducerContractDeps`] from handed `member` ahead of `_overrides`.
#[must_use]
pub fn build_chain_forms_producer_contract_deps(
    member: Arc<dyn IChainFormsPort>,
    _overrides: ChainFormsProducerContractDepsOverrides,
) -> ChainFormsProducerContractDeps {
    ChainFormsProducerContractDeps { member }
}

/// Optional field overrides for [`build_chain_forms_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsProducerContractParamsOverrides {
    /// Optional replacement [`ChainFormsDeclaration`].
    pub declaration: Option<ChainFormsDeclaration>,
    /// Optional replacement seeded `proptest` case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `ChaCha` seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`ChainFormsProducerContractParams`] defaulting to [`EVM_CHAIN_FORMS_DECLARATION`].
#[must_use]
pub fn build_chain_forms_producer_contract_params(
    overrides: ChainFormsProducerContractParamsOverrides,
) -> ChainFormsProducerContractParams {
    ChainFormsProducerContractParams {
        declaration: overrides.declaration.unwrap_or(EVM_CHAIN_FORMS_DECLARATION),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONTRACT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or([DEFAULT_CONTRACT_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_chain_forms_producer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsProducerContractPayloadOverrides {
    /// Optional replacement ordered persisted producer regression sequence.
    pub regression_cases: Option<Vec<ChainFormsProducerRegressionCase>>,
}

/// Builds a valid move-only [`ChainFormsProducerContractPayload`] defaulting to an empty regression sequence.
#[must_use]
pub fn build_chain_forms_producer_contract_payload(
    overrides: ChainFormsProducerContractPayloadOverrides,
) -> ChainFormsProducerContractPayload {
    ChainFormsProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_chain_forms_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsProducerContractSuccessReturnOverrides {
    /// Optional replacement [`ChainFormsIdentifier`].
    pub identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`ChainFormsProducerContractSuccessReturn`].
#[must_use]
pub fn build_chain_forms_producer_contract_success_return(
    overrides: ChainFormsProducerContractSuccessReturnOverrides,
) -> ChainFormsProducerContractSuccessReturn {
    ChainFormsProducerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm),
        cases_verified: overrides
            .cases_verified
            .unwrap_or(DEFAULT_CONTRACT_CASES_VERIFIED),
    }
}

/// Standalone function mock matching [`super::ChainFormsProducerContractFn`] with zero extra parameters and zero hidden call-recording state.
pub fn mock_run_chain_forms_producer_contract(
    _deps: &ChainFormsProducerContractDeps,
    params: ChainFormsProducerContractParams,
    _payload: ChainFormsProducerContractPayload,
) -> ChainFormsProducerContractReturn {
    Ok(build_chain_forms_producer_contract_success_return(
        ChainFormsProducerContractSuccessReturnOverrides {
            identifier: Some(params.declaration.identifier),
            ..ChainFormsProducerContractSuccessReturnOverrides::default()
        },
    ))
}

/// Optional field overrides for [`build_chain_forms_consumer_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsConsumerRegressionCaseOverrides {
    /// Optional replacement [`ChainFormsConsumerContractCheck`].
    pub check: Option<ChainFormsConsumerContractCheck>,
    /// Optional replacement [`ChainFormsOperationParams`].
    pub operation_params: Option<ChainFormsOperationParams>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`ChainFormsInvocationEnvelope`].
    pub envelope: Option<ChainFormsInvocationEnvelope>,
    /// Optional replacement expected unconsumed single-use input count.
    pub expected_single_use_count: Option<usize>,
}

/// Builds a valid move-only [`ChainFormsConsumerRegressionCase`] defaulting to `AcceptedFormsAndBounds`.
#[must_use]
pub fn build_chain_forms_consumer_regression_case(
    overrides: ChainFormsConsumerRegressionCaseOverrides,
) -> ChainFormsConsumerRegressionCase {
    let operation_params = overrides.operation_params.unwrap_or_else(|| {
        ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
            DerivePrincipalParamsOverrides::default(),
        ))
    });
    let chain = operation_params_chain(&operation_params);
    ChainFormsConsumerRegressionCase {
        check: overrides
            .check
            .unwrap_or(ChainFormsConsumerContractCheck::AcceptedFormsAndBounds),
        operation_params,
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides
            .envelope
            .unwrap_or_else(|| ChainFormsInvocationEnvelope::Fresh(default_input_for_chain(chain))),
        expected_single_use_count: overrides.expected_single_use_count.unwrap_or(0),
    }
}

/// Handed-collaborator override struct for [`build_chain_forms_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsConsumerContractDepsOverrides {}

/// Builds [`ChainFormsConsumerContractDeps`] from handed `member` ahead of `_overrides`.
#[must_use]
pub fn build_chain_forms_consumer_contract_deps(
    member: Arc<dyn IChainFormsPort>,
    _overrides: ChainFormsConsumerContractDepsOverrides,
) -> ChainFormsConsumerContractDeps {
    ChainFormsConsumerContractDeps { member }
}

/// Optional field overrides for [`build_chain_forms_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsConsumerContractParamsOverrides {
    /// Optional replacement [`ChainFormsDeclaration`].
    pub declaration: Option<ChainFormsDeclaration>,
    /// Optional replacement seeded `proptest` case count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `ChaCha` seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds valid [`ChainFormsConsumerContractParams`] defaulting to [`EVM_CHAIN_FORMS_DECLARATION`].
#[must_use]
pub fn build_chain_forms_consumer_contract_params(
    overrides: ChainFormsConsumerContractParamsOverrides,
) -> ChainFormsConsumerContractParams {
    ChainFormsConsumerContractParams {
        declaration: overrides.declaration.unwrap_or(EVM_CHAIN_FORMS_DECLARATION),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONTRACT_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or([DEFAULT_CONTRACT_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_chain_forms_consumer_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChainFormsConsumerContractPayloadOverrides {
    /// Optional replacement ordered persisted consumer regression sequence.
    pub regression_cases: Option<Vec<ChainFormsConsumerRegressionCase>>,
}

/// Builds a valid move-only [`ChainFormsConsumerContractPayload`] defaulting to an empty regression sequence.
#[must_use]
pub fn build_chain_forms_consumer_contract_payload(
    overrides: ChainFormsConsumerContractPayloadOverrides,
) -> ChainFormsConsumerContractPayload {
    ChainFormsConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_chain_forms_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`ChainFormsIdentifier`].
    pub identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds a valid [`ChainFormsConsumerContractSuccessReturn`].
#[must_use]
pub fn build_chain_forms_consumer_contract_success_return(
    overrides: ChainFormsConsumerContractSuccessReturnOverrides,
) -> ChainFormsConsumerContractSuccessReturn {
    ChainFormsConsumerContractSuccessReturn {
        identifier: overrides.identifier.unwrap_or(ChainFormsIdentifier::Evm),
        cases_verified: overrides
            .cases_verified
            .unwrap_or(DEFAULT_CONTRACT_CASES_VERIFIED),
    }
}

/// Standalone function mock matching [`super::ChainFormsConsumerContractFn`] with zero extra parameters and zero hidden call-recording state.
pub fn mock_run_chain_forms_consumer_contract(
    _deps: &ChainFormsConsumerContractDeps,
    params: ChainFormsConsumerContractParams,
    _payload: ChainFormsConsumerContractPayload,
) -> ChainFormsConsumerContractReturn {
    Ok(build_chain_forms_consumer_contract_success_return(
        ChainFormsConsumerContractSuccessReturnOverrides {
            identifier: Some(params.declaration.identifier),
            ..ChainFormsConsumerContractSuccessReturnOverrides::default()
        },
    ))
}
