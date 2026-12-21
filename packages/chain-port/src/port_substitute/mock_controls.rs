//! Reusable `test-support` builders for [`super::ChainPortSubstitute`] stateful control-method `Params`, `Payload`, and `*SuccessReturn` structs.

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{PrincipalId, SettlementTierIdentifier};
use protocol_products::key_commitment::HandshakeKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::ledger_views::{
    AuthorizationDenialReason, AuthorizationEvaluationOutcome, AuthorizationItemEvaluation,
    AuthorizationItemEvaluationOverrides, ChainAccountStateView, ChainIdentifier,
    ChainResourceEstimate, DeploymentLedgerRecordView, RecoveredArchiveEnvelope,
    SettlementReference, build_authorization_item_evaluation,
};
use crate::port::ChainProofVerificationOutcome;

use super::interface::{ChainSubstituteEndpointHealth, ChainSubstituteTransferStage};
use super::interface_controls::{
    AdvanceTierOrReorgParams, AdvanceTierOrReorgPayload, AdvanceTierOrReorgSuccessReturn,
    ApplyLifecycleTransitionParams, ApplyLifecycleTransitionPayload,
    ApplyLifecycleTransitionSuccessReturn, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, ConfigureEndpointPostureSuccessReturn,
    UpsertLedgerRecordsParams, UpsertLedgerRecordsPayload, UpsertLedgerRecordsSuccessReturn,
};
use super::interface_state::{
    ChainSubstituteActivePosture, ChainSubstituteAliasKey, ChainSubstituteAssetEntry,
    ChainSubstituteBatchPageEntry, ChainSubstituteEntitlementViewsEntry,
    ChainSubstituteGrantPageEntry,
};
use super::mock::{
    DEFAULT_HEAD_HEIGHT, DEFAULT_HEAD_TIMESTAMP, DEFAULT_OBSERVED_NOW, DEFAULT_TAU_SOFT_SECONDS,
    default_authorized_eval_for_decl, default_full_declaration_for_chain,
    default_inspection_for_reference, default_reference_for_decl,
};

/// Optional field overrides for [`build_configure_endpoint_posture_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConfigureEndpointPostureParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
}

/// Builds valid [`ConfigureEndpointPostureParams`].
#[must_use]
pub fn build_configure_endpoint_posture_params(
    overrides: ConfigureEndpointPostureParamsOverrides,
) -> ConfigureEndpointPostureParams {
    ConfigureEndpointPostureParams {
        expected_chain: overrides.expected_chain.unwrap_or(ChainIdentifier::Base),
    }
}

/// Optional field overrides for [`build_configure_endpoint_posture_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigureEndpointPosturePayloadOverrides {
    /// Optional replacement `posture`.
    pub posture: Option<ChainSubstituteActivePosture>,
}

/// Builds valid [`ConfigureEndpointPosturePayload`].
#[must_use]
pub fn build_configure_endpoint_posture_payload(
    overrides: ConfigureEndpointPosturePayloadOverrides,
) -> ConfigureEndpointPosturePayload {
    ConfigureEndpointPosturePayload {
        posture: overrides
            .posture
            .unwrap_or(ChainSubstituteActivePosture::HealthyCanonical),
    }
}

/// Optional field overrides for [`build_configure_endpoint_posture_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConfigureEndpointPostureSuccessReturnOverrides {
    /// Optional replacement `active_health`.
    pub active_health: Option<ChainSubstituteEndpointHealth>,
}

/// Builds valid [`ConfigureEndpointPostureSuccessReturn`].
#[must_use]
pub fn build_configure_endpoint_posture_success_return(
    overrides: ConfigureEndpointPostureSuccessReturnOverrides,
) -> ConfigureEndpointPostureSuccessReturn {
    ConfigureEndpointPostureSuccessReturn {
        active_health: overrides
            .active_health
            .unwrap_or(ChainSubstituteEndpointHealth::HealthyCanonical),
    }
}

/// Optional field overrides for [`build_advance_tier_or_reorg_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceTierOrReorgParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
}

/// Builds valid [`AdvanceTierOrReorgParams`].
#[must_use]
pub fn build_advance_tier_or_reorg_params(
    overrides: AdvanceTierOrReorgParamsOverrides,
) -> AdvanceTierOrReorgParams {
    AdvanceTierOrReorgParams {
        expected_chain: overrides.expected_chain.unwrap_or(ChainIdentifier::Base),
    }
}

/// Optional field overrides for [`build_advance_tier_or_reorg_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdvanceTierOrReorgPayloadOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<AdvanceTierOrReorgPayload>,
}

/// Builds valid [`AdvanceTierOrReorgPayload`] advancing canonical `Soft` head by one block.
#[must_use]
pub fn build_advance_tier_or_reorg_payload(
    overrides: AdvanceTierOrReorgPayloadOverrides,
) -> AdvanceTierOrReorgPayload {
    overrides.payload.unwrap_or_else(|| {
        let decl = default_full_declaration_for_chain(ChainIdentifier::Base);
        let new_head = default_reference_for_decl(
            &decl,
            DEFAULT_HEAD_HEIGHT.saturating_add(1),
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP.saturating_add(12),
        );
        let canonical_inspection = default_inspection_for_reference(
            new_head,
            DEFAULT_OBSERVED_NOW.saturating_add(12),
            None,
        );
        AdvanceTierOrReorgPayload::AdvanceCanonicalHead {
            new_head,
            canonical_inspection,
        }
    })
}

/// Optional field overrides for [`build_advance_tier_or_reorg_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdvanceTierOrReorgSuccessReturnOverrides {
    /// Optional replacement `active_tier_head`.
    pub active_tier_head: Option<SettlementReference>,
    /// Optional replacement `rolled_back_transfer_count`.
    pub rolled_back_transfer_count: Option<usize>,
    /// Optional replacement `recorded_reorg`.
    pub recorded_reorg: Option<bool>,
}

/// Builds valid [`AdvanceTierOrReorgSuccessReturn`].
#[must_use]
pub fn build_advance_tier_or_reorg_success_return(
    overrides: AdvanceTierOrReorgSuccessReturnOverrides,
) -> AdvanceTierOrReorgSuccessReturn {
    let active_tier_head = overrides.active_tier_head.unwrap_or_else(|| {
        let decl = default_full_declaration_for_chain(ChainIdentifier::Base);
        default_reference_for_decl(
            &decl,
            DEFAULT_HEAD_HEIGHT.saturating_add(1),
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP.saturating_add(12),
        )
    });
    AdvanceTierOrReorgSuccessReturn {
        active_tier_head,
        rolled_back_transfer_count: overrides.rolled_back_transfer_count.unwrap_or(0),
        recorded_reorg: overrides.recorded_reorg.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_apply_lifecycle_transition_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ApplyLifecycleTransitionParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
}

/// Builds valid [`ApplyLifecycleTransitionParams`].
#[must_use]
pub fn build_apply_lifecycle_transition_params(
    overrides: ApplyLifecycleTransitionParamsOverrides,
) -> ApplyLifecycleTransitionParams {
    ApplyLifecycleTransitionParams {
        expected_chain: overrides.expected_chain.unwrap_or(ChainIdentifier::Base),
    }
}

/// Optional field overrides for [`build_apply_lifecycle_transition_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyLifecycleTransitionPayloadOverrides {
    /// Optional replacement `payload`.
    pub payload: Option<ApplyLifecycleTransitionPayload>,
}

/// Builds valid [`ApplyLifecycleTransitionPayload`] representing a pre-`Hard` `EC-08` outbound-transfer stop.
#[must_use]
pub fn build_apply_lifecycle_transition_payload(
    overrides: ApplyLifecycleTransitionPayloadOverrides,
) -> ApplyLifecycleTransitionPayload {
    overrides.payload.unwrap_or_else(|| {
        let decl = default_full_declaration_for_chain(ChainIdentifier::Base);
        let head = default_reference_for_decl(
            &decl,
            DEFAULT_HEAD_HEIGHT,
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP,
        );
        let base_eval = default_authorized_eval_for_decl(&decl, head);
        let denied_eval =
            build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
                attempt_context: Some(base_eval.attempt_context().clone()),
                declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
                valid_until_unix_seconds: Some(None),
                outcome: Some(AuthorizationEvaluationOutcome::Denied {
                    reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
                    active_interval: None,
                }),
            });
        ApplyLifecycleTransitionPayload::ObservePreHardOutboundTransfer {
            observed_at_reference: head,
            denied_evaluation: Box::new(denied_eval),
            updated_batch_page: None,
            updated_entitlement_views: None,
        }
    })
}

/// Optional field overrides for [`build_apply_lifecycle_transition_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplyLifecycleTransitionSuccessReturnOverrides {
    /// Optional replacement `active_transfer_stage`.
    pub active_transfer_stage: Option<Option<ChainSubstituteTransferStage>>,
    /// Optional replacement `revoked_handshake_key`.
    pub revoked_handshake_key: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement `updated_record_count`.
    pub updated_record_count: Option<usize>,
}

/// Builds valid [`ApplyLifecycleTransitionSuccessReturn`].
#[must_use]
pub fn build_apply_lifecycle_transition_success_return(
    overrides: ApplyLifecycleTransitionSuccessReturnOverrides,
) -> ApplyLifecycleTransitionSuccessReturn {
    ApplyLifecycleTransitionSuccessReturn {
        active_transfer_stage: overrides
            .active_transfer_stage
            .unwrap_or(Some(ChainSubstituteTransferStage::ObservedPreHardStop)),
        revoked_handshake_key: overrides.revoked_handshake_key.unwrap_or(None),
        updated_record_count: overrides.updated_record_count.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_upsert_ledger_records_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpsertLedgerRecordsParamsOverrides {
    /// Optional replacement `expected_chain`.
    pub expected_chain: Option<ChainIdentifier>,
}

/// Builds valid [`UpsertLedgerRecordsParams`].
#[must_use]
pub fn build_upsert_ledger_records_params(
    overrides: UpsertLedgerRecordsParamsOverrides,
) -> UpsertLedgerRecordsParams {
    UpsertLedgerRecordsParams {
        expected_chain: overrides.expected_chain.unwrap_or(ChainIdentifier::Base),
    }
}

/// Optional field overrides for [`build_upsert_ledger_records_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertLedgerRecordsPayloadOverrides {
    /// Optional replacement `authorization_evaluations`.
    pub authorization_evaluations: Option<Vec<AuthorizationItemEvaluation>>,
    /// Optional replacement `authorization_batch_pages`.
    pub authorization_batch_pages: Option<Vec<ChainSubstituteBatchPageEntry>>,
    /// Optional replacement `deployments`.
    pub deployments: Option<Vec<DeploymentLedgerRecordView>>,
    /// Optional replacement `assets_by_root`.
    pub assets_by_root: Option<BTreeMap<MerkleRoot, ChainSubstituteAssetEntry>>,
    /// Optional replacement `aliases_to_root`.
    pub aliases_to_root: Option<BTreeMap<ChainSubstituteAliasKey, MerkleRoot>>,
    /// Optional replacement `entitlement_views`.
    pub entitlement_views: Option<Vec<ChainSubstituteEntitlementViewsEntry>>,
    /// Optional replacement `grant_request_pages`.
    pub grant_request_pages: Option<Vec<ChainSubstituteGrantPageEntry>>,
    /// Optional replacement `accounts_by_principal`.
    pub accounts_by_principal: Option<BTreeMap<PrincipalId, ChainAccountStateView>>,
    /// Optional replacement `proof_verifications`.
    pub proof_verifications: Option<Vec<ChainProofVerificationOutcome>>,
    /// Optional replacement `archive_envelopes`.
    pub archive_envelopes: Option<Vec<RecoveredArchiveEnvelope>>,
    /// Optional replacement `resource_estimates`.
    pub resource_estimates: Option<Vec<ChainResourceEstimate>>,
}

/// Builds valid [`UpsertLedgerRecordsPayload`].
#[must_use]
pub fn build_upsert_ledger_records_payload(
    overrides: UpsertLedgerRecordsPayloadOverrides,
) -> UpsertLedgerRecordsPayload {
    UpsertLedgerRecordsPayload {
        authorization_evaluations: overrides.authorization_evaluations.unwrap_or_default(),
        authorization_batch_pages: overrides.authorization_batch_pages.unwrap_or_default(),
        deployments: overrides.deployments.unwrap_or_default(),
        assets_by_root: overrides.assets_by_root.unwrap_or_default(),
        aliases_to_root: overrides.aliases_to_root.unwrap_or_default(),
        entitlement_views: overrides.entitlement_views.unwrap_or_default(),
        grant_request_pages: overrides.grant_request_pages.unwrap_or_default(),
        accounts_by_principal: overrides.accounts_by_principal.unwrap_or_default(),
        proof_verifications: overrides.proof_verifications.unwrap_or_default(),
        archive_envelopes: overrides.archive_envelopes.unwrap_or_default(),
        resource_estimates: overrides.resource_estimates.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_upsert_ledger_records_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpsertLedgerRecordsSuccessReturnOverrides {
    /// Optional replacement `upserted_record_count`.
    pub upserted_record_count: Option<usize>,
}

/// Builds valid [`UpsertLedgerRecordsSuccessReturn`].
#[must_use]
pub fn build_upsert_ledger_records_success_return(
    overrides: UpsertLedgerRecordsSuccessReturnOverrides,
) -> UpsertLedgerRecordsSuccessReturn {
    UpsertLedgerRecordsSuccessReturn {
        upserted_record_count: overrides.upserted_record_count.unwrap_or(1),
    }
}
