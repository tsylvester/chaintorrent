//! Reusable `#[cfg(any(test, feature = "test-support"))]` `Option`-override builders, standalone function mocks, and re-exports of seeded call-input generators and producer/consumer contract test runners for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::ready;
use std::sync::Arc;

use crate::declaration::{
    ChainInputForms, ChainInputSlot, ChainMemberDeclaration, ChainMemberDeclarationOverrides,
    ChainOperation, ChainStagePlanParams, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceInputFormsOverrides, EstimateFeeAndResourcesInputFormsOverrides,
    EvaluateAuthorizationBatchInputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    InspectReferenceTierInputFormsOverrides, ReadAccountAndEnvelopeKeysInputFormsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides,
    ReadDeploymentAndLocatorsInputFormsOverrides,
    ReadEntitlementTransitionsAndLocksInputFormsOverrides,
    ReadGrantRequestsBatchInputFormsOverrides, ReadServiceDeclarationInputFormsOverrides,
    RecoverArchiveEnvelopeInputFormsOverrides, VerifyStateAndEventProofsInputFormsOverrides,
    build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_input_forms, build_estimate_fee_and_resources_input_forms,
    build_evaluate_authorization_batch_input_forms, build_evaluate_authorization_input_forms,
    build_inspect_reference_tier_input_forms, build_read_account_and_envelope_keys_input_forms,
    build_read_asset_supply_and_parameter_sets_input_forms,
    build_read_deployment_and_locators_input_forms,
    build_read_entitlement_transitions_and_locks_input_forms,
    build_read_grant_requests_batch_input_forms, build_read_service_declaration_input_forms,
    build_recover_archive_envelope_input_forms, build_verify_state_and_event_proofs_input_forms,
};
use crate::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, ChainReceiptSlot, ChainRefusalDetail,
    build_chain_error,
};
use crate::ledger_views::{
    ChainIdentifier, ChainReadObservationContext, ChainReadObservationContextOverrides,
    SettlementReferenceOverrides, build_chain_read_observation_context, build_settlement_reference,
};
use crate::port::{
    CurrentSettlementReferenceOutputOverrides, EstimateFeeAndResourcesOutputOverrides,
    EvaluateAuthorizationBatchOutputOverrides, EvaluateAuthorizationOutputOverrides, IChainPort,
    InspectReferenceTierOutputOverrides, ReadAccountAndEnvelopeKeysOutputOverrides,
    ReadAssetSupplyAndParameterSetsOutputOverrides, ReadDeploymentAndLocatorsOutputOverrides,
    ReadEntitlementTransitionsAndLocksOutputOverrides, ReadGrantRequestsBatchOutputOverrides,
    RecoverArchiveEnvelopeOutputOverrides, VerifyStateAndEventProofsOutputOverrides,
    build_current_settlement_reference_output, build_estimate_fee_and_resources_output,
    build_evaluate_authorization_batch_output, build_evaluate_authorization_output,
    build_inspect_reference_tier_output, build_read_account_and_envelope_keys_output,
    build_read_asset_supply_and_parameter_sets_output, build_read_deployment_and_locators_output,
    build_read_entitlement_transitions_and_locks_output, build_read_grant_requests_batch_output,
    build_recover_archive_envelope_output, build_verify_state_and_event_proofs_output,
};

use super::interface::{
    ChainCallDeps, ChainCallDepsConstructorParams, ChainCallFuture, ChainCallOutput,
    ChainCallParams, ChainCallPayload, ChainEndpointOrdinal, ChainEndpointOrdinalConstructorParams,
    ChainInvocationEnvelope, ChainRegisteredEndpoint, ChainRegisteredEndpointConstructorParams,
    PRIMARY_CHAIN_ENDPOINT_INDEX,
};

pub use super::mock_consumer::run_chain_consumer_contract;
pub use super::mock_contract_builders::{
    ChainCallRegressionFixtureOverrides, ChainConsumerContractDepsOverrides,
    ChainConsumerContractParamsOverrides, ChainConsumerContractPayloadOverrides,
    ChainConsumerContractSummaryOverrides, ChainProducerContractDepsOverrides,
    ChainProducerContractParamsOverrides, ChainProducerContractPayloadOverrides,
    ChainProducerContractSummaryOverrides, build_chain_call_regression_fixture,
    build_chain_consumer_contract_deps, build_chain_consumer_contract_params,
    build_chain_consumer_contract_payload, build_chain_consumer_contract_summary,
    build_chain_producer_contract_deps, build_chain_producer_contract_params,
    build_chain_producer_contract_payload, build_chain_producer_contract_summary,
    mock_run_chain_consumer_contract, mock_run_chain_producer_contract,
};
pub use super::mock_producer::run_chain_producer_contract;
pub use super::mock_samples::{
    arb_valid_chain_call_sample, persisted_chain_call_regression_fixtures,
};
pub use super::mock_samples_malformed::arb_malformed_chain_call_sample;

pub(super) const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];
pub(super) const DEFAULT_SEEDED_CASES_PER_OPERATION: u16 = 4_u16;

pub(super) fn default_post_admission_operations() -> BTreeSet<ChainOperation> {
    let mut ops = BTreeSet::new();
    for op in ChainOperation::ALL {
        if op != ChainOperation::ReadServiceDeclaration {
            ops.insert(op);
        }
    }
    ops
}

pub(super) fn default_input_forms_for(
    identifier: ChainIdentifier,
    operation: ChainOperation,
) -> ChainInputForms {
    match operation {
        ChainOperation::ReadServiceDeclaration => ChainInputForms::ReadServiceDeclaration(
            build_read_service_declaration_input_forms(ReadServiceDeclarationInputFormsOverrides {
                chain_identifier: Some(identifier),
                ..ReadServiceDeclarationInputFormsOverrides::default()
            }),
        ),
        ChainOperation::CurrentSettlementReference => ChainInputForms::CurrentSettlementReference(
            build_current_settlement_reference_input_forms(
                CurrentSettlementReferenceInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..CurrentSettlementReferenceInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::InspectReferenceTier => ChainInputForms::InspectReferenceTier(
            build_inspect_reference_tier_input_forms(InspectReferenceTierInputFormsOverrides {
                chain_identifier: Some(identifier),
                ..InspectReferenceTierInputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorization => ChainInputForms::EvaluateAuthorization(
            build_evaluate_authorization_input_forms(EvaluateAuthorizationInputFormsOverrides {
                chain_identifier: Some(identifier),
                ..EvaluateAuthorizationInputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorizationBatch => ChainInputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_input_forms(
                EvaluateAuthorizationBatchInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..EvaluateAuthorizationBatchInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadDeploymentAndLocators => ChainInputForms::ReadDeploymentAndLocators(
            build_read_deployment_and_locators_input_forms(
                ReadDeploymentAndLocatorsInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..ReadDeploymentAndLocatorsInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        chain_identifier: Some(identifier),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks => {
            ChainInputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_input_forms(
                    ReadEntitlementTransitionsAndLocksInputFormsOverrides {
                        chain_identifier: Some(identifier),
                        ..ReadEntitlementTransitionsAndLocksInputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadGrantRequestsBatch => {
            ChainInputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_input_forms(
                ReadGrantRequestsBatchInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..ReadGrantRequestsBatchInputFormsOverrides::default()
                },
            ))
        }
        ChainOperation::ReadAccountAndEnvelopeKeys => ChainInputForms::ReadAccountAndEnvelopeKeys(
            build_read_account_and_envelope_keys_input_forms(
                ReadAccountAndEnvelopeKeysInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..ReadAccountAndEnvelopeKeysInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::VerifyStateAndEventProofs => ChainInputForms::VerifyStateAndEventProofs(
            build_verify_state_and_event_proofs_input_forms(
                VerifyStateAndEventProofsInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..VerifyStateAndEventProofsInputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::RecoverArchiveEnvelope => ChainInputForms::RecoverArchiveEnvelope(
            build_recover_archive_envelope_input_forms(RecoverArchiveEnvelopeInputFormsOverrides {
                chain_identifier: Some(identifier),
                ..RecoverArchiveEnvelopeInputFormsOverrides::default()
            }),
        ),
        ChainOperation::EstimateFeeAndResources => {
            ChainInputForms::EstimateFeeAndResources(build_estimate_fee_and_resources_input_forms(
                EstimateFeeAndResourcesInputFormsOverrides {
                    chain_identifier: Some(identifier),
                    ..EstimateFeeAndResourcesInputFormsOverrides::default()
                },
            ))
        }
    }
}

/// Optional field overrides for [`build_chain_endpoint_ordinal_constructor_params`] and [`build_chain_endpoint_ordinal`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainEndpointOrdinalConstructorParamsOverrides {
    /// Optional replacement zero-based endpoint ordinal (`0_u8..16_u8`).
    pub ordinal: Option<u8>,
}

/// Builds valid [`ChainEndpointOrdinalConstructorParams`] defaulting to [`PRIMARY_CHAIN_ENDPOINT_INDEX`].
#[must_use]
pub fn build_chain_endpoint_ordinal_constructor_params(
    overrides: ChainEndpointOrdinalConstructorParamsOverrides,
) -> ChainEndpointOrdinalConstructorParams {
    ChainEndpointOrdinalConstructorParams {
        ordinal: overrides.ordinal.unwrap_or(PRIMARY_CHAIN_ENDPOINT_INDEX),
    }
}

/// Builds a validated [`ChainEndpointOrdinal`] defaulting to [`PRIMARY_CHAIN_ENDPOINT_INDEX`].
#[must_use]
pub fn build_chain_endpoint_ordinal(
    overrides: ChainEndpointOrdinalConstructorParamsOverrides,
) -> ChainEndpointOrdinal {
    ChainEndpointOrdinal::try_new(build_chain_endpoint_ordinal_constructor_params(overrides))
        .expect("built ChainEndpointOrdinalConstructorParams satisfy 0..MAX_CONFIGURED_ENDPOINTS_PER_CHAIN")
}

/// Optional field overrides for [`build_chain_registered_endpoint_constructor_params`] and [`build_chain_registered_endpoint`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainRegisteredEndpointConstructorParamsOverrides {
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement [`ChainMemberDeclaration`].
    pub declaration: Option<ChainMemberDeclaration>,
}

/// Builds valid [`ChainRegisteredEndpointConstructorParams`] taking handed `port: Arc<dyn IChainPort>` ahead of `overrides`.
#[must_use]
pub fn build_chain_registered_endpoint_constructor_params(
    port: Arc<dyn IChainPort>,
    overrides: ChainRegisteredEndpointConstructorParamsOverrides,
) -> ChainRegisteredEndpointConstructorParams {
    ChainRegisteredEndpointConstructorParams {
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_chain_member_declaration(ChainMemberDeclarationOverrides::default())
        }),
        port,
    }
}

/// Builds a validated [`ChainRegisteredEndpoint`] taking handed `port: Arc<dyn IChainPort>` ahead of `overrides`.
#[must_use]
pub fn build_chain_registered_endpoint(
    port: Arc<dyn IChainPort>,
    overrides: ChainRegisteredEndpointConstructorParamsOverrides,
) -> ChainRegisteredEndpoint {
    ChainRegisteredEndpoint::try_new(build_chain_registered_endpoint_constructor_params(
        port, overrides,
    ))
    .expect("built ChainRegisteredEndpointConstructorParams admit post-admission operations")
}

/// Fieldless optional overrides struct for [`build_chain_call_deps_constructor_params`] and [`build_chain_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainCallDepsConstructorParamsOverrides;

/// Builds valid [`ChainCallDepsConstructorParams`] taking handed `endpoints: Vec<ChainRegisteredEndpoint>` ahead of `overrides`.
#[must_use]
pub fn build_chain_call_deps_constructor_params(
    endpoints: Vec<ChainRegisteredEndpoint>,
    _overrides: ChainCallDepsConstructorParamsOverrides,
) -> ChainCallDepsConstructorParams {
    ChainCallDepsConstructorParams { endpoints }
}

/// Builds a validated [`ChainCallDeps`] taking handed `endpoints: Vec<ChainRegisteredEndpoint>` ahead of `overrides`.
#[must_use]
pub fn build_chain_call_deps(
    endpoints: Vec<ChainRegisteredEndpoint>,
    overrides: ChainCallDepsConstructorParamsOverrides,
) -> ChainCallDeps {
    ChainCallDeps::try_new(build_chain_call_deps_constructor_params(
        endpoints, overrides,
    ))
    .expect("handed ChainRegisteredEndpoint list satisfies ChainCallDeps invariants")
}

/// Optional field overrides for [`build_chain_call_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainCallParamsOverrides {
    /// Optional replacement [`ChainIdentifier`].
    pub identifier: Option<ChainIdentifier>,
    /// Optional replacement [`ChainEndpointOrdinal`].
    pub endpoint_ordinal: Option<ChainEndpointOrdinal>,
    /// Optional replacement [`ChainStagePlanParams`].
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement [`ChainInputForms`].
    pub input_forms: Option<ChainInputForms>,
}

/// Builds chain-aligned valid [`ChainCallParams`] across `ChainIdentifier::Base` and `ChainIdentifier::ChainPq`.
#[must_use]
pub fn build_chain_call_params(overrides: ChainCallParamsOverrides) -> ChainCallParams {
    let identifier = overrides
        .identifier
        .or_else(|| {
            overrides
                .plan_params
                .as_ref()
                .map(ChainStagePlanParams::expected_chain)
        })
        .or_else(|| {
            overrides
                .input_forms
                .as_ref()
                .map(ChainInputForms::chain_identifier)
        })
        .unwrap_or(ChainIdentifier::Base);
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        let operation = overrides.input_forms.as_ref().map_or(
            ChainOperation::EvaluateAuthorization,
            ChainInputForms::operation,
        );
        build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
            expected_chain: Some(identifier),
            operation: Some(operation),
            ..ChainStagePlanParamsOverrides::default()
        })
    });
    let input_forms = overrides
        .input_forms
        .unwrap_or_else(|| default_input_forms_for(identifier, plan_params.operation()));
    ChainCallParams {
        identifier,
        endpoint_ordinal: overrides.endpoint_ordinal.unwrap_or_else(|| {
            build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default())
        }),
        plan_params,
        input_forms,
    }
}

/// Optional field overrides for [`build_chain_call_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainCallPayloadOverrides {
    /// Optional replacement [`ChainReadObservationContext`].
    pub observation_context: Option<ChainReadObservationContext>,
}

/// Builds valid [`ChainCallPayload`] taking handed `envelope: ChainInvocationEnvelope<'a>` ahead of `overrides`.
#[must_use]
pub fn build_chain_call_payload<'a>(
    envelope: ChainInvocationEnvelope<'a>,
    overrides: ChainCallPayloadOverrides,
) -> ChainCallPayload<'a> {
    let observation_context = overrides.observation_context.unwrap_or_else(|| {
        build_chain_read_observation_context(ChainReadObservationContextOverrides {
            settlement_reference: Some(build_settlement_reference(
                SettlementReferenceOverrides::default(),
            )),
            ..ChainReadObservationContextOverrides::default()
        })
    });
    ChainCallPayload {
        observation_context,
        envelope,
    }
}

/// Standalone function mock matching [`super::interface::CallChainFn`] with zero extra parameters or hidden call-recording state.
pub fn mock_call_chain<'a>(
    _deps: &'a ChainCallDeps,
    params: ChainCallParams,
    _payload: ChainCallPayload<'a>,
) -> ChainCallFuture<'a> {
    let outcome = match params.plan_params.operation() {
        ChainOperation::ReadServiceDeclaration => Err(build_chain_error(ChainErrorOverrides {
            disposition: Some(ChainDisposition::ValueRefusal),
            member: Some(Some(params.identifier)),
            operation: Some(ChainOperation::ReadServiceDeclaration),
            cause: Some(ChainCauseInput::RefusalDetail(Box::new(
                ChainRefusalDetail::ReceiptFormRefusal {
                    slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                    declaration_error: None,
                },
            ))),
            ..ChainErrorOverrides::default()
        })),
        ChainOperation::CurrentSettlementReference => Ok(
            ChainCallOutput::CurrentSettlementReference(build_current_settlement_reference_output(
                CurrentSettlementReferenceOutputOverrides::default(),
            )),
        ),
        ChainOperation::InspectReferenceTier => Ok(ChainCallOutput::InspectReferenceTier(
            build_inspect_reference_tier_output(InspectReferenceTierOutputOverrides::default()),
        )),
        ChainOperation::EvaluateAuthorization => Ok(ChainCallOutput::EvaluateAuthorization(
            build_evaluate_authorization_output(EvaluateAuthorizationOutputOverrides::default()),
        )),
        ChainOperation::EvaluateAuthorizationBatch => Ok(
            ChainCallOutput::EvaluateAuthorizationBatch(build_evaluate_authorization_batch_output(
                EvaluateAuthorizationBatchOutputOverrides::default(),
            )),
        ),
        ChainOperation::ReadDeploymentAndLocators => Ok(
            ChainCallOutput::ReadDeploymentAndLocators(build_read_deployment_and_locators_output(
                ReadDeploymentAndLocatorsOutputOverrides::default(),
            )),
        ),
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            Ok(ChainCallOutput::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_output(
                    ReadAssetSupplyAndParameterSetsOutputOverrides::default(),
                ),
            ))
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks => {
            Ok(ChainCallOutput::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_output(
                    ReadEntitlementTransitionsAndLocksOutputOverrides::default(),
                ),
            ))
        }
        ChainOperation::ReadGrantRequestsBatch => Ok(ChainCallOutput::ReadGrantRequestsBatch(
            build_read_grant_requests_batch_output(ReadGrantRequestsBatchOutputOverrides::default()),
        )),
        ChainOperation::ReadAccountAndEnvelopeKeys => {
            Ok(ChainCallOutput::ReadAccountAndEnvelopeKeys(
                build_read_account_and_envelope_keys_output(
                    ReadAccountAndEnvelopeKeysOutputOverrides::default(),
                ),
            ))
        }
        ChainOperation::VerifyStateAndEventProofs => Ok(
            ChainCallOutput::VerifyStateAndEventProofs(build_verify_state_and_event_proofs_output(
                VerifyStateAndEventProofsOutputOverrides::default(),
            )),
        ),
        ChainOperation::RecoverArchiveEnvelope => Ok(ChainCallOutput::RecoverArchiveEnvelope(
            build_recover_archive_envelope_output(RecoverArchiveEnvelopeOutputOverrides::default()),
        )),
        ChainOperation::EstimateFeeAndResources => Ok(ChainCallOutput::EstimateFeeAndResources(
            build_estimate_fee_and_resources_output(
                EstimateFeeAndResourcesOutputOverrides::default(),
            ),
        )),
    };
    Box::pin(ready(outcome))
}
