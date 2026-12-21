//! Reusable `test-support` builders for `EC-08` entitlement lifecycle records, pre-`Hard` reorg entries, and monotonic tier timelines in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{
    EntitlementId, PrincipalId, SettlementTierIdentifier,
};

use crate::ledger_views::{
    AuthorizationItemEvaluation, ChainIdentifier, ReferenceTierInspectionView, SettlementReference,
    SettlementReferenceOverrides, build_settlement_reference,
};

use super::interface::ChainSubstituteTransferStage;
use super::interface_state::{
    ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
    ChainSubstituteTierTimeline, ChainSubstituteTierTimelineConstructorParams,
    ValidAuthorizedLifecycleRecordParams, ValidChainSubstituteTierTimelineParams,
    VerifiedAuthorizedEvaluation, VerifiedChainDeclarationAndHead,
};
use super::mock::{
    DEFAULT_HEAD_HEIGHT, DEFAULT_HEAD_TIMESTAMP, DEFAULT_OBSERVED_NOW,
    VerifiedAuthorizedEvaluationOverrides, VerifiedChainDeclarationAndHeadOverrides,
    build_verified_authorized_evaluation, build_verified_chain_declaration_and_head,
    default_authorized_eval_for_decl, default_chain_id_for, default_full_declaration_for_chain,
    default_inspection_for_reference, default_reference_for_decl,
};

/// Optional field overrides for [`build_chain_substitute_entitlement_lifecycle_record_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `stage`.
    pub stage: Option<ChainSubstituteTransferStage>,
    /// Optional replacement `observed_at_reference`.
    pub observed_at_reference: Option<SettlementReference>,
    /// Optional replacement `hard_destruction_reference`.
    pub hard_destruction_reference: Option<Option<SettlementReference>>,
    /// Optional replacement `active_evaluation`.
    pub active_evaluation: Option<AuthorizationItemEvaluation>,
    /// Optional replacement `pre_hard_authorized_backup`.
    pub pre_hard_authorized_backup: Option<Option<AuthorizationItemEvaluation>>,
}

/// Builds valid [`ChainSubstituteEntitlementLifecycleRecordConstructorParams`].
#[must_use]
pub fn build_chain_substitute_entitlement_lifecycle_record_constructor_params(
    overrides: ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides,
) -> ChainSubstituteEntitlementLifecycleRecordConstructorParams {
    let active_evaluation = overrides.active_evaluation.unwrap_or_else(|| {
        let chain = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
        let decl = default_full_declaration_for_chain(chain);
        let head = overrides.observed_at_reference.unwrap_or_else(|| {
            default_reference_for_decl(
                &decl,
                DEFAULT_HEAD_HEIGHT,
                SettlementTierIdentifier::Soft,
                DEFAULT_HEAD_TIMESTAMP,
            )
        });
        default_authorized_eval_for_decl(&decl, head)
    });
    let ctx = active_evaluation.attempt_context();
    let observed_at_reference = overrides
        .observed_at_reference
        .unwrap_or(*ctx.settlement_reference());
    ChainSubstituteEntitlementLifecycleRecordConstructorParams {
        chain_identifier: overrides
            .chain_identifier
            .unwrap_or_else(|| observed_at_reference.chain_identifier()),
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| ctx.entitlement_contract().clone()),
        entitlement_id: overrides
            .entitlement_id
            .unwrap_or_else(|| ctx.entitlement_id().clone()),
        stage: overrides
            .stage
            .unwrap_or(ChainSubstituteTransferStage::ActiveHolderAuthorized),
        observed_at_reference,
        hard_destruction_reference: overrides.hard_destruction_reference.unwrap_or(None),
        active_evaluation,
        pre_hard_authorized_backup: overrides.pre_hard_authorized_backup.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_valid_authorized_lifecycle_record_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidAuthorizedLifecycleRecordParamsOverrides {
    /// Optional replacement `verified_authorized`.
    pub verified_authorized: Option<VerifiedAuthorizedEvaluation>,
}

/// Builds valid [`ValidAuthorizedLifecycleRecordParams`].
#[must_use]
pub fn build_valid_authorized_lifecycle_record_params(
    overrides: ValidAuthorizedLifecycleRecordParamsOverrides,
) -> ValidAuthorizedLifecycleRecordParams {
    ValidAuthorizedLifecycleRecordParams {
        verified_authorized: overrides.verified_authorized.unwrap_or_else(|| {
            build_verified_authorized_evaluation(VerifiedAuthorizedEvaluationOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_chain_substitute_entitlement_lifecycle_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementLifecycleRecordOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `entitlement_contract`.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement `entitlement_id`.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement `stage`.
    pub stage: Option<ChainSubstituteTransferStage>,
    /// Optional replacement `observed_at_reference`.
    pub observed_at_reference: Option<SettlementReference>,
    /// Optional replacement `hard_destruction_reference`.
    pub hard_destruction_reference: Option<Option<SettlementReference>>,
    /// Optional replacement `active_evaluation`.
    pub active_evaluation: Option<AuthorizationItemEvaluation>,
    /// Optional replacement `pre_hard_authorized_backup`.
    pub pre_hard_authorized_backup: Option<Option<AuthorizationItemEvaluation>>,
}

/// Builds a validated [`ChainSubstituteEntitlementLifecycleRecord`].
#[must_use]
pub fn build_chain_substitute_entitlement_lifecycle_record(
    overrides: ChainSubstituteEntitlementLifecycleRecordOverrides,
) -> ChainSubstituteEntitlementLifecycleRecord {
    ChainSubstituteEntitlementLifecycleRecord::try_new(
        build_chain_substitute_entitlement_lifecycle_record_constructor_params(
            ChainSubstituteEntitlementLifecycleRecordConstructorParamsOverrides {
                chain_identifier: overrides.chain_identifier,
                entitlement_contract: overrides.entitlement_contract,
                entitlement_id: overrides.entitlement_id,
                stage: overrides.stage,
                observed_at_reference: overrides.observed_at_reference,
                hard_destruction_reference: overrides.hard_destruction_reference,
                active_evaluation: overrides.active_evaluation,
                pre_hard_authorized_backup: overrides.pre_hard_authorized_backup,
            },
        ),
    )
    .expect("built ChainSubstituteEntitlementLifecycleRecordConstructorParams satisfy EC-08")
}

/// Optional field overrides for [`build_chain_substitute_superseded_reorg_entry_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteSupersededReorgEntryConstructorParamsOverrides {
    /// Optional replacement `superseded_reference`.
    pub superseded_reference: Option<SettlementReference>,
    /// Optional replacement `superseded_inspection`.
    pub superseded_inspection: Option<ReferenceTierInspectionView>,
    /// Optional replacement `replacement_reference`.
    pub replacement_reference: Option<Option<SettlementReference>>,
}

/// Builds valid [`ChainSubstituteSupersededReorgEntryConstructorParams`].
#[must_use]
pub fn build_chain_substitute_superseded_reorg_entry_constructor_params(
    overrides: ChainSubstituteSupersededReorgEntryConstructorParamsOverrides,
) -> ChainSubstituteSupersededReorgEntryConstructorParams {
    let decl = default_full_declaration_for_chain(ChainIdentifier::Base);
    let superseded_reference = overrides.superseded_reference.unwrap_or_else(|| {
        default_reference_for_decl(
            &decl,
            DEFAULT_HEAD_HEIGHT.saturating_sub(1),
            SettlementTierIdentifier::Soft,
            DEFAULT_HEAD_TIMESTAMP.saturating_sub(12),
        )
    });
    let superseded_inspection = overrides.superseded_inspection.unwrap_or_else(|| {
        default_inspection_for_reference(superseded_reference, DEFAULT_OBSERVED_NOW, None)
    });
    let replacement_reference = overrides.replacement_reference.unwrap_or_else(|| {
        let chain = superseded_reference.chain_identifier();
        Some(build_settlement_reference(SettlementReferenceOverrides {
            chain_identifier: Some(chain),
            chain_id_number: Some(superseded_reference.chain_id_number()),
            block_height: Some(superseded_reference.block_height().saturating_add(1)),
            settlement_tier: Some(SettlementTierIdentifier::Soft),
            block_timestamp_unix_seconds: Some(
                superseded_reference
                    .block_timestamp_unix_seconds()
                    .saturating_add(12),
            ),
            ..SettlementReferenceOverrides::default()
        }))
    });
    ChainSubstituteSupersededReorgEntryConstructorParams {
        superseded_reference,
        superseded_inspection,
        replacement_reference,
    }
}

/// Optional field overrides for [`build_chain_substitute_superseded_reorg_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteSupersededReorgEntryOverrides {
    /// Optional replacement `superseded_reference`.
    pub superseded_reference: Option<SettlementReference>,
    /// Optional replacement `superseded_inspection`.
    pub superseded_inspection: Option<ReferenceTierInspectionView>,
    /// Optional replacement `replacement_reference`.
    pub replacement_reference: Option<Option<SettlementReference>>,
}

/// Builds a validated [`ChainSubstituteSupersededReorgEntry`].
#[must_use]
pub fn build_chain_substitute_superseded_reorg_entry(
    overrides: ChainSubstituteSupersededReorgEntryOverrides,
) -> ChainSubstituteSupersededReorgEntry {
    ChainSubstituteSupersededReorgEntry::try_new(
        build_chain_substitute_superseded_reorg_entry_constructor_params(
            ChainSubstituteSupersededReorgEntryConstructorParamsOverrides {
                superseded_reference: overrides.superseded_reference,
                superseded_inspection: overrides.superseded_inspection,
                replacement_reference: overrides.replacement_reference,
            },
        ),
    )
    .expect("built ChainSubstituteSupersededReorgEntryConstructorParams supersede pre-Hard ref")
}

/// Optional field overrides for [`build_chain_substitute_tier_timeline_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteTierTimelineConstructorParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `chain_id_number`.
    pub chain_id_number: Option<u64>,
    /// Optional replacement `tier_heads`.
    pub tier_heads: Option<BTreeMap<SettlementTierIdentifier, SettlementReference>>,
    /// Optional replacement `canonical_inspections`.
    pub canonical_inspections: Option<Vec<ReferenceTierInspectionView>>,
    /// Optional replacement `superseded_reorgs`.
    pub superseded_reorgs: Option<Vec<ChainSubstituteSupersededReorgEntry>>,
}

/// Builds valid [`ChainSubstituteTierTimelineConstructorParams`].
#[must_use]
pub fn build_chain_substitute_tier_timeline_constructor_params(
    overrides: ChainSubstituteTierTimelineConstructorParamsOverrides,
) -> ChainSubstituteTierTimelineConstructorParams {
    let chain_identifier = overrides.chain_identifier.unwrap_or(ChainIdentifier::Base);
    let chain_id_number = overrides
        .chain_id_number
        .unwrap_or_else(|| default_chain_id_for(chain_identifier));
    let default_head = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(chain_identifier),
        chain_id_number: Some(chain_id_number),
        block_height: Some(DEFAULT_HEAD_HEIGHT),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(DEFAULT_HEAD_TIMESTAMP),
        ..SettlementReferenceOverrides::default()
    });
    let tier_heads = overrides
        .tier_heads
        .unwrap_or_else(|| BTreeMap::from([(SettlementTierIdentifier::Soft, default_head)]));
    let canonical_inspections = overrides.canonical_inspections.unwrap_or_else(|| {
        tier_heads
            .values()
            .map(|r| default_inspection_for_reference(*r, DEFAULT_OBSERVED_NOW, None))
            .collect()
    });
    ChainSubstituteTierTimelineConstructorParams {
        chain_identifier,
        chain_id_number,
        tier_heads,
        canonical_inspections,
        superseded_reorgs: overrides.superseded_reorgs.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_valid_chain_substitute_tier_timeline_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidChainSubstituteTierTimelineParamsOverrides {
    /// Optional replacement `verified_head`.
    pub verified_head: Option<VerifiedChainDeclarationAndHead>,
}

/// Builds valid [`ValidChainSubstituteTierTimelineParams`].
#[must_use]
pub fn build_valid_chain_substitute_tier_timeline_params(
    overrides: ValidChainSubstituteTierTimelineParamsOverrides,
) -> ValidChainSubstituteTierTimelineParams {
    ValidChainSubstituteTierTimelineParams {
        verified_head: overrides.verified_head.unwrap_or_else(|| {
            build_verified_chain_declaration_and_head(
                VerifiedChainDeclarationAndHeadOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_chain_substitute_tier_timeline`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteTierTimelineOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `chain_id_number`.
    pub chain_id_number: Option<u64>,
    /// Optional replacement `tier_heads`.
    pub tier_heads: Option<BTreeMap<SettlementTierIdentifier, SettlementReference>>,
    /// Optional replacement `canonical_inspections`.
    pub canonical_inspections: Option<Vec<ReferenceTierInspectionView>>,
    /// Optional replacement `superseded_reorgs`.
    pub superseded_reorgs: Option<Vec<ChainSubstituteSupersededReorgEntry>>,
}

/// Builds a validated [`ChainSubstituteTierTimeline`].
#[must_use]
pub fn build_chain_substitute_tier_timeline(
    overrides: ChainSubstituteTierTimelineOverrides,
) -> ChainSubstituteTierTimeline {
    ChainSubstituteTierTimeline::try_new(build_chain_substitute_tier_timeline_constructor_params(
        ChainSubstituteTierTimelineConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            chain_id_number: overrides.chain_id_number,
            tier_heads: overrides.tier_heads,
            canonical_inspections: overrides.canonical_inspections,
            superseded_reorgs: overrides.superseded_reorgs,
        },
    ))
    .expect("built ChainSubstituteTierTimelineConstructorParams satisfy monotonic invariants")
}
