//! Reusable `test-support` builders for deployment, asset-supply, entitlement-transition, grant-request, and account-key port structs in [`super`].

use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, DeploymentIdConstructorParamsOverrides, EntitlementId,
    EntitlementIdConstructorParamsOverrides, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, PrincipalId, PrincipalIdConstructorParamsOverrides,
    build_deployment_id, build_entitlement_id, build_interval_index, build_principal_id,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{ChainOperation, ChainStagePlanParams};
use crate::ledger_views::{
    AssetLedgerStateView, AssetLedgerStateViewOverrides, ChainAccountStateView,
    ChainAccountStateViewOverrides, ChainReadObservationContext,
    ChainReadObservationContextOverrides, DeploymentLedgerRecordView,
    DeploymentLedgerRecordViewOverrides, EntitlementIntervalStateView,
    EntitlementIntervalStateViewOverrides, EntitlementTransitionRecordView,
    EntitlementTransitionRecordViewOverrides, GrantRequestBatchPageView,
    GrantRequestBatchPageViewOverrides, PaymentLockStateView, PaymentLockStateViewOverrides,
    SettlementReference, SettlementReferenceOverrides, build_asset_ledger_state_view,
    build_chain_account_state_view, build_chain_read_observation_context,
    build_deployment_ledger_record_view, build_entitlement_interval_state_view,
    build_entitlement_transition_record_view, build_grant_request_batch_page_view,
    build_payment_lock_state_view, build_settlement_reference,
};

use super::interface_catalog_and_proofs::{
    AssetLedgerQueryTarget, ReadAccountAndEnvelopeKeysOutput, ReadAccountAndEnvelopeKeysParams,
    ReadAccountAndEnvelopeKeysPayload, ReadAssetSupplyAndParameterSetsOutput,
    ReadAssetSupplyAndParameterSetsParams, ReadAssetSupplyAndParameterSetsPayload,
    ReadDeploymentAndLocatorsOutput, ReadDeploymentAndLocatorsParams,
    ReadDeploymentAndLocatorsPayload, ReadEntitlementTransitionsAndLocksOutput,
    ReadEntitlementTransitionsAndLocksParams, ReadEntitlementTransitionsAndLocksPayload,
    ReadGrantRequestsBatchOutput, ReadGrantRequestsBatchParams, ReadGrantRequestsBatchPayload,
};
use super::mock::default_plan_params_for_operation;

const DEFAULT_GRANT_REQUEST_MAX_PAGE_ITEMS: u16 = 16;

/// Optional field overrides for [`build_read_deployment_and_locators_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`ReadDeploymentAndLocatorsParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_deployment_and_locators_params(
    overrides: ReadDeploymentAndLocatorsParamsOverrides,
) -> ReadDeploymentAndLocatorsParams {
    ReadDeploymentAndLocatorsParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::ReadDeploymentAndLocators)
        }),
    }
}

/// Optional field overrides for [`build_read_deployment_and_locators_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `deployment_id`.
    pub deployment_id: Option<DeploymentId>,
}

/// Builds a valid [`ReadDeploymentAndLocatorsPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_deployment_and_locators_payload(
    overrides: ReadDeploymentAndLocatorsPayloadOverrides,
) -> ReadDeploymentAndLocatorsPayload {
    ReadDeploymentAndLocatorsPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_read_deployment_and_locators_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadDeploymentAndLocatorsOutputOverrides {
    /// Optional replacement `deployment`.
    pub deployment: Option<DeploymentLedgerRecordView>,
}

/// Builds a valid [`ReadDeploymentAndLocatorsOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_deployment_and_locators_output(
    overrides: ReadDeploymentAndLocatorsOutputOverrides,
) -> ReadDeploymentAndLocatorsOutput {
    ReadDeploymentAndLocatorsOutput {
        deployment: overrides.deployment.unwrap_or_else(|| {
            build_deployment_ledger_record_view(DeploymentLedgerRecordViewOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_read_asset_supply_and_parameter_sets_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`ReadAssetSupplyAndParameterSetsParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_asset_supply_and_parameter_sets_params(
    overrides: ReadAssetSupplyAndParameterSetsParamsOverrides,
) -> ReadAssetSupplyAndParameterSetsParams {
    ReadAssetSupplyAndParameterSetsParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::ReadAssetSupplyAndParameterSets)
        }),
    }
}

/// Optional field overrides for [`build_read_asset_supply_and_parameter_sets_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `query`.
    pub query: Option<AssetLedgerQueryTarget>,
}

/// Builds a valid [`ReadAssetSupplyAndParameterSetsPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_asset_supply_and_parameter_sets_payload(
    overrides: ReadAssetSupplyAndParameterSetsPayloadOverrides,
) -> ReadAssetSupplyAndParameterSetsPayload {
    ReadAssetSupplyAndParameterSetsPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        query: overrides
            .query
            .unwrap_or_else(|| AssetLedgerQueryTarget::AssetRoot {
                asset_root: build_merkle_root(MerkleRootConstructorParamsOverrides::default()),
                root_product: None,
            }),
    }
}

/// Optional field overrides for [`build_read_asset_supply_and_parameter_sets_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAssetSupplyAndParameterSetsOutputOverrides {
    /// Optional replacement `asset_state`.
    pub asset_state: Option<AssetLedgerStateView>,
    /// Optional replacement `registered_deployments`.
    pub registered_deployments: Option<Vec<DeploymentId>>,
}

/// Builds a valid [`ReadAssetSupplyAndParameterSetsOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_asset_supply_and_parameter_sets_output(
    overrides: ReadAssetSupplyAndParameterSetsOutputOverrides,
) -> ReadAssetSupplyAndParameterSetsOutput {
    let asset_state = overrides
        .asset_state
        .unwrap_or_else(|| build_asset_ledger_state_view(AssetLedgerStateViewOverrides::default()));
    let registered_deployments = overrides
        .registered_deployments
        .unwrap_or_else(|| asset_state.deployment_ids().to_vec());
    ReadAssetSupplyAndParameterSetsOutput {
        asset_state,
        registered_deployments,
    }
}

/// Optional field overrides for [`build_read_entitlement_transitions_and_locks_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
}

/// Builds a valid [`ReadEntitlementTransitionsAndLocksParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_entitlement_transitions_and_locks_params(
    overrides: ReadEntitlementTransitionsAndLocksParamsOverrides,
) -> ReadEntitlementTransitionsAndLocksParams {
    ReadEntitlementTransitionsAndLocksParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::ReadEntitlementTransitionsAndLocks)
        }),
    }
}

/// Optional field overrides for [`build_read_entitlement_transitions_and_locks_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `target_interval`.
    pub target_interval: Option<Option<IntervalIndex>>,
}

/// Builds a valid [`ReadEntitlementTransitionsAndLocksPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_entitlement_transitions_and_locks_payload(
    overrides: ReadEntitlementTransitionsAndLocksPayloadOverrides,
) -> ReadEntitlementTransitionsAndLocksPayload {
    ReadEntitlementTransitionsAndLocksPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        entitlement_contract: overrides.entitlement_contract.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides::default())
        }),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_read_entitlement_transitions_and_locks_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadEntitlementTransitionsAndLocksOutputOverrides {
    /// Optional replacement `interval_state`.
    pub interval_state: Option<EntitlementIntervalStateView>,
    /// Optional replacement `active_or_latest_lock`.
    pub active_or_latest_lock: Option<Option<PaymentLockStateView>>,
    /// Optional replacement `transitions`.
    pub transitions: Option<Vec<EntitlementTransitionRecordView>>,
}

/// Builds a valid [`ReadEntitlementTransitionsAndLocksOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_entitlement_transitions_and_locks_output(
    overrides: ReadEntitlementTransitionsAndLocksOutputOverrides,
) -> ReadEntitlementTransitionsAndLocksOutput {
    ReadEntitlementTransitionsAndLocksOutput {
        interval_state: overrides.interval_state.unwrap_or_else(|| {
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides::default())
        }),
        active_or_latest_lock: overrides.active_or_latest_lock.unwrap_or_else(|| {
            Some(build_payment_lock_state_view(
                PaymentLockStateViewOverrides::default(),
            ))
        }),
        transitions: overrides.transitions.unwrap_or_else(|| {
            vec![build_entitlement_transition_record_view(
                EntitlementTransitionRecordViewOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_read_grant_requests_batch_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `include_closed_requests`.
    pub include_closed_requests: Option<bool>,
}

/// Builds a valid [`ReadGrantRequestsBatchParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_grant_requests_batch_params(
    overrides: ReadGrantRequestsBatchParamsOverrides,
) -> ReadGrantRequestsBatchParams {
    ReadGrantRequestsBatchParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::ReadGrantRequestsBatch)
        }),
        include_closed_requests: overrides.include_closed_requests.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_read_grant_requests_batch_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `asset_root`.
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement `requester_filter`.
    pub requester_filter: Option<Option<PrincipalId>>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `max_page_items`.
    pub max_page_items: Option<u16>,
}

/// Builds a valid [`ReadGrantRequestsBatchPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_grant_requests_batch_payload(
    overrides: ReadGrantRequestsBatchPayloadOverrides,
) -> ReadGrantRequestsBatchPayload {
    ReadGrantRequestsBatchPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        requester_filter: overrides.requester_filter.unwrap_or(None),
        page_offset: overrides.page_offset.unwrap_or(0),
        max_page_items: overrides
            .max_page_items
            .unwrap_or(DEFAULT_GRANT_REQUEST_MAX_PAGE_ITEMS),
    }
}

/// Optional field overrides for [`build_read_grant_requests_batch_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadGrantRequestsBatchOutputOverrides {
    /// Optional replacement `page`.
    pub page: Option<GrantRequestBatchPageView>,
}

/// Builds a valid [`ReadGrantRequestsBatchOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_grant_requests_batch_output(
    overrides: ReadGrantRequestsBatchOutputOverrides,
) -> ReadGrantRequestsBatchOutput {
    ReadGrantRequestsBatchOutput {
        page: overrides.page.unwrap_or_else(|| {
            build_grant_request_batch_page_view(GrantRequestBatchPageViewOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_read_account_and_envelope_keys_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysParamsOverrides {
    /// Optional replacement `plan_params`.
    pub plan_params: Option<ChainStagePlanParams>,
    /// Optional replacement `suite_filter`.
    pub suite_filter: Option<Option<CompatibilitySuiteId>>,
}

/// Builds a valid [`ReadAccountAndEnvelopeKeysParams`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_account_and_envelope_keys_params(
    overrides: ReadAccountAndEnvelopeKeysParamsOverrides,
) -> ReadAccountAndEnvelopeKeysParams {
    ReadAccountAndEnvelopeKeysParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            default_plan_params_for_operation(ChainOperation::ReadAccountAndEnvelopeKeys)
        }),
        suite_filter: overrides.suite_filter.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_read_account_and_envelope_keys_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysPayloadOverrides {
    /// Optional replacement `observation_context`.
    pub observation_context: Option<ChainReadObservationContext>,
    /// Optional replacement `reference`.
    pub reference: Option<SettlementReference>,
    /// Optional replacement `account_principal`.
    pub account_principal: Option<PrincipalId>,
}

/// Builds a valid [`ReadAccountAndEnvelopeKeysPayload`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_account_and_envelope_keys_payload(
    overrides: ReadAccountAndEnvelopeKeysPayloadOverrides,
) -> ReadAccountAndEnvelopeKeysPayload {
    ReadAccountAndEnvelopeKeysPayload {
        observation_context: overrides.observation_context.unwrap_or_else(|| {
            build_chain_read_observation_context(ChainReadObservationContextOverrides::default())
        }),
        reference: overrides
            .reference
            .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default())),
        account_principal: overrides.account_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_read_account_and_envelope_keys_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadAccountAndEnvelopeKeysOutputOverrides {
    /// Optional replacement `account_state`.
    pub account_state: Option<ChainAccountStateView>,
}

/// Builds a valid [`ReadAccountAndEnvelopeKeysOutput`] instance with documented defaults and field overrides.
#[must_use]
pub fn build_read_account_and_envelope_keys_output(
    overrides: ReadAccountAndEnvelopeKeysOutputOverrides,
) -> ReadAccountAndEnvelopeKeysOutput {
    ReadAccountAndEnvelopeKeysOutput {
        account_state: overrides.account_state.unwrap_or_else(|| {
            build_chain_account_state_view(ChainAccountStateViewOverrides::default())
        }),
    }
}
