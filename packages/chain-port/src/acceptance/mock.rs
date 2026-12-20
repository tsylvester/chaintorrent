//! Reusable `test-support` `Option`-override builders and standalone function mock [`mock_accept_chain`] for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};

use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainMemberDeclarationOverrides, ChainOperation,
    ChainOutputForms, ChainStagePlanParams, ChainStagePlanParamsOverrides,
    CurrentSettlementReferenceOutputFormsOverrides, EstimateFeeAndResourcesOutputFormsOverrides,
    EvaluateAuthorizationBatchOutputFormsOverrides, EvaluateAuthorizationInputFormsOverrides,
    EvaluateAuthorizationOutputFormsOverrides, InspectReferenceTierOutputFormsOverrides,
    ReadAccountAndEnvelopeKeysOutputFormsOverrides,
    ReadAssetSupplyAndParameterSetsOutputFormsOverrides,
    ReadDeploymentAndLocatorsOutputFormsOverrides,
    ReadEntitlementTransitionsAndLocksOutputFormsOverrides,
    ReadGrantRequestsBatchOutputFormsOverrides, ReadServiceDeclarationOutputFormsOverrides,
    RecoverArchiveEnvelopeOutputFormsOverrides, VerifyStateAndEventProofsOutputFormsOverrides,
    build_chain_member_declaration, build_chain_stage_plan_params,
    build_current_settlement_reference_output_forms, build_estimate_fee_and_resources_output_forms,
    build_evaluate_authorization_batch_output_forms, build_evaluate_authorization_input_forms,
    build_evaluate_authorization_output_forms, build_inspect_reference_tier_output_forms,
    build_read_account_and_envelope_keys_output_forms,
    build_read_asset_supply_and_parameter_sets_output_forms,
    build_read_deployment_and_locators_output_forms,
    build_read_entitlement_transitions_and_locks_output_forms,
    build_read_grant_requests_batch_output_forms, build_read_service_declaration_output_forms,
    build_recover_archive_envelope_output_forms, build_verify_state_and_event_proofs_output_forms,
};

use super::interface::{
    ChainAcceptanceDeps, ChainAcceptanceParams, ChainAcceptancePayload, ChainAcceptanceReturn,
    ChainSingleUseInspection,
};

/// Fieldless optional-override struct for [`build_chain_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptanceDepsOverrides;

/// Builds valid [`ChainAcceptanceDeps`].
#[must_use]
pub fn build_chain_acceptance_deps(
    _overrides: ChainAcceptanceDepsOverrides,
) -> ChainAcceptanceDeps {
    ChainAcceptanceDeps
}

/// Optional field overrides for [`build_chain_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptanceParamsOverrides {
    /// Optional override for `params.declaration`.
    pub declaration: Option<ChainMemberDeclaration>,
    /// Optional override for `params.plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds valid [`ChainAcceptanceParams`], aligning whichever field is omitted with the supplied member or plan chain across both `Base` and `ChainPq`.
#[must_use]
pub fn build_chain_acceptance_params(
    overrides: ChainAcceptanceParamsOverrides,
) -> ChainAcceptanceParams {
    match (overrides.declaration, overrides.plan_params) {
        (Some(declaration), Some(plan_params)) => ChainAcceptanceParams {
            declaration,
            plan_params,
        },
        (Some(declaration), None) => {
            let plan_params = build_chain_stage_plan_params(ChainStagePlanParamsOverrides {
                expected_chain: Some(declaration.identifier()),
                ..ChainStagePlanParamsOverrides::default()
            });
            ChainAcceptanceParams {
                declaration,
                plan_params,
            }
        }
        (None, Some(plan_params)) => {
            let declaration = build_chain_member_declaration(ChainMemberDeclarationOverrides {
                identifier: Some(plan_params.expected_chain()),
                ..ChainMemberDeclarationOverrides::default()
            });
            ChainAcceptanceParams {
                declaration,
                plan_params,
            }
        }
        (None, None) => ChainAcceptanceParams {
            declaration: build_chain_member_declaration(ChainMemberDeclarationOverrides::default()),
            plan_params: build_chain_stage_plan_params(ChainStagePlanParamsOverrides::default()),
        },
    }
}

/// Optional field overrides for [`build_chain_acceptance_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptancePayloadOverrides {
    /// Optional override for `payload.input_forms`.
    pub input_forms: Option<ChainInputForms>,
    /// Optional override for `payload.execution_scope`.
    pub execution_scope: Option<IdempotencyScopeKind>,
    /// Optional override for `payload.output_custody_mode`.
    pub output_custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional override for `payload.single_use_inspection`.
    pub single_use_inspection: Option<ChainSingleUseInspection>,
}

/// Builds valid [`ChainAcceptancePayload`] defaulting to Stage-1 `Base` `EvaluateAuthorization` under `StageExecution`, `PublicMultiUse`, and `FoldDeclarationOnly`.
#[must_use]
pub fn build_chain_acceptance_payload(
    overrides: ChainAcceptancePayloadOverrides,
) -> ChainAcceptancePayload {
    ChainAcceptancePayload {
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            ChainInputForms::EvaluateAuthorization(build_evaluate_authorization_input_forms(
                EvaluateAuthorizationInputFormsOverrides::default(),
            ))
        }),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        output_custody_mode: overrides
            .output_custody_mode
            .unwrap_or(OutputSlotCustodyMode::PublicMultiUse),
        single_use_inspection: overrides
            .single_use_inspection
            .unwrap_or(ChainSingleUseInspection::FoldDeclarationOnly),
    }
}

/// Standalone function mock matching [`super::AcceptChainFn`] with zero extra parameters or hidden call-recording state.
pub fn mock_accept_chain(
    _deps: &ChainAcceptanceDeps,
    params: ChainAcceptanceParams,
    payload: ChainAcceptancePayload,
) -> ChainAcceptanceReturn {
    let chain = params.declaration.identifier();
    let output_forms = match payload.input_forms.operation() {
        ChainOperation::ReadServiceDeclaration => {
            ChainOutputForms::ReadServiceDeclaration(build_read_service_declaration_output_forms(
                ReadServiceDeclarationOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadServiceDeclarationOutputFormsOverrides::default()
                },
            ))
        }
        ChainOperation::CurrentSettlementReference => ChainOutputForms::CurrentSettlementReference(
            build_current_settlement_reference_output_forms(
                CurrentSettlementReferenceOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..CurrentSettlementReferenceOutputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::InspectReferenceTier => ChainOutputForms::InspectReferenceTier(
            build_inspect_reference_tier_output_forms(InspectReferenceTierOutputFormsOverrides {
                chain_identifier: Some(chain),
                ..InspectReferenceTierOutputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorization => ChainOutputForms::EvaluateAuthorization(
            build_evaluate_authorization_output_forms(EvaluateAuthorizationOutputFormsOverrides {
                chain_identifier: Some(chain),
                ..EvaluateAuthorizationOutputFormsOverrides::default()
            }),
        ),
        ChainOperation::EvaluateAuthorizationBatch => ChainOutputForms::EvaluateAuthorizationBatch(
            build_evaluate_authorization_batch_output_forms(
                EvaluateAuthorizationBatchOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..EvaluateAuthorizationBatchOutputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadDeploymentAndLocators => ChainOutputForms::ReadDeploymentAndLocators(
            build_read_deployment_and_locators_output_forms(
                ReadDeploymentAndLocatorsOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadDeploymentAndLocatorsOutputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::ReadAssetSupplyAndParameterSets => {
            ChainOutputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_output_forms(
                    ReadAssetSupplyAndParameterSetsOutputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadAssetSupplyAndParameterSetsOutputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadEntitlementTransitionsAndLocks => {
            ChainOutputForms::ReadEntitlementTransitionsAndLocks(
                build_read_entitlement_transitions_and_locks_output_forms(
                    ReadEntitlementTransitionsAndLocksOutputFormsOverrides {
                        chain_identifier: Some(chain),
                        ..ReadEntitlementTransitionsAndLocksOutputFormsOverrides::default()
                    },
                ),
            )
        }
        ChainOperation::ReadGrantRequestsBatch => {
            ChainOutputForms::ReadGrantRequestsBatch(build_read_grant_requests_batch_output_forms(
                ReadGrantRequestsBatchOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadGrantRequestsBatchOutputFormsOverrides::default()
                },
            ))
        }
        ChainOperation::ReadAccountAndEnvelopeKeys => ChainOutputForms::ReadAccountAndEnvelopeKeys(
            build_read_account_and_envelope_keys_output_forms(
                ReadAccountAndEnvelopeKeysOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..ReadAccountAndEnvelopeKeysOutputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::VerifyStateAndEventProofs => ChainOutputForms::VerifyStateAndEventProofs(
            build_verify_state_and_event_proofs_output_forms(
                VerifyStateAndEventProofsOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..VerifyStateAndEventProofsOutputFormsOverrides::default()
                },
            ),
        ),
        ChainOperation::RecoverArchiveEnvelope => {
            ChainOutputForms::RecoverArchiveEnvelope(build_recover_archive_envelope_output_forms(
                RecoverArchiveEnvelopeOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..RecoverArchiveEnvelopeOutputFormsOverrides::default()
                },
            ))
        }
        ChainOperation::EstimateFeeAndResources => ChainOutputForms::EstimateFeeAndResources(
            build_estimate_fee_and_resources_output_forms(
                EstimateFeeAndResourcesOutputFormsOverrides {
                    chain_identifier: Some(chain),
                    ..EstimateFeeAndResourcesOutputFormsOverrides::default()
                },
            ),
        ),
    };
    Ok(output_forms)
}
