//! Reusable `test-support` builders for named ledger entries, divergent overlays, [`ChainSubstituteInitialState`], and real stateful [`ChainPortSubstitute`] instances across `Base` and `Chain_PQ`.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{DeploymentId, PrincipalId};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::ChainMemberDeclaration;
use crate::ledger_views::{
    AssetLedgerStateView, AssetLedgerStateViewOverrides, AttemptContextOverrides,
    AuthorizationBatchPageView, AuthorizationEvaluationBatchRequest,
    AuthorizationEvaluationOutcome, AuthorizationItemEvaluation,
    AuthorizationItemEvaluationOverrides, ChainAccountStateView, ChainIdentifier,
    ChainResourceEstimate, DeploymentLedgerRecordView, EntitlementIntervalStateView,
    EntitlementIntervalStateViewOverrides, EntitlementTransitionRecordView,
    GrantRequestBatchPageView, PaymentLockStateView, RecoveredArchiveEnvelope, SettlementReference,
    build_asset_ledger_state_view, build_attempt_context, build_authorization_item_evaluation,
    build_entitlement_interval_state_view,
};
use crate::port::ChainProofVerificationOutcome;

use super::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteConstructorParams, ChainSubstituteActivePosture,
    ChainSubstituteAliasKey, ChainSubstituteAssetEntry, ChainSubstituteBatchPageEntry,
    ChainSubstituteDivergentOverlay, ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementViewsEntry, ChainSubstituteGrantPageEntry,
    ChainSubstituteInitialState, ChainSubstituteInitialStateConstructorParams,
    ChainSubstituteTierTimeline, ValidChainSubstituteInitialStateParams,
    VerifiedSubstitutePostureBinding,
};
use super::mock::{
    DEFAULT_ALIAS_NAMESPACE, DEFAULT_TAU_SOFT_SECONDS, VerifiedSubstitutePostureBindingOverrides,
    build_verified_substitute_posture_binding,
};
use super::mock_seed::build_seeded_chain_bundle;

/// Optional field overrides for [`build_chain_substitute_alias_key`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainSubstituteAliasKeyOverrides {
    /// Optional replacement `namespace`.
    pub namespace: Option<String>,
    /// Optional replacement `opaque_version_key`.
    pub opaque_version_key: Option<Vec<u8>>,
}

/// Builds a valid [`ChainSubstituteAliasKey`].
#[must_use]
pub fn build_chain_substitute_alias_key(
    overrides: ChainSubstituteAliasKeyOverrides,
) -> ChainSubstituteAliasKey {
    ChainSubstituteAliasKey {
        namespace: overrides
            .namespace
            .unwrap_or_else(|| DEFAULT_ALIAS_NAMESPACE.to_owned()),
        opaque_version_key: overrides
            .opaque_version_key
            .unwrap_or_else(|| b"v1.0.0".to_vec()),
    }
}

/// Optional field overrides for [`build_chain_substitute_asset_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteAssetEntryOverrides {
    /// Optional replacement `asset_state`.
    pub asset_state: Option<AssetLedgerStateView>,
    /// Optional replacement `registered_deployments`.
    pub registered_deployments: Option<Vec<DeploymentId>>,
}

/// Builds a valid [`ChainSubstituteAssetEntry`].
#[must_use]
pub fn build_chain_substitute_asset_entry(
    overrides: ChainSubstituteAssetEntryOverrides,
) -> ChainSubstituteAssetEntry {
    let asset_state = overrides
        .asset_state
        .unwrap_or_else(|| build_asset_ledger_state_view(AssetLedgerStateViewOverrides::default()));
    let registered_deployments = overrides
        .registered_deployments
        .unwrap_or_else(|| asset_state.deployment_ids().to_vec());
    ChainSubstituteAssetEntry {
        asset_state,
        registered_deployments,
    }
}

/// Optional field overrides for [`build_chain_substitute_entitlement_views_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteEntitlementViewsEntryOverrides {
    /// Optional replacement `interval_state`.
    pub interval_state: Option<EntitlementIntervalStateView>,
    /// Optional replacement `active_or_latest_lock`.
    pub active_or_latest_lock: Option<Option<PaymentLockStateView>>,
    /// Optional replacement `transitions`.
    pub transitions: Option<Vec<EntitlementTransitionRecordView>>,
}

/// Builds a valid [`ChainSubstituteEntitlementViewsEntry`].
#[must_use]
pub fn build_chain_substitute_entitlement_views_entry(
    overrides: ChainSubstituteEntitlementViewsEntryOverrides,
) -> ChainSubstituteEntitlementViewsEntry {
    ChainSubstituteEntitlementViewsEntry {
        interval_state: overrides.interval_state.unwrap_or_else(|| {
            build_entitlement_interval_state_view(EntitlementIntervalStateViewOverrides::default())
        }),
        active_or_latest_lock: overrides.active_or_latest_lock.unwrap_or(None),
        transitions: overrides.transitions.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_chain_substitute_batch_page_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteBatchPageEntryOverrides {
    /// Optional replacement `batch_request`.
    pub batch_request: Option<AuthorizationEvaluationBatchRequest>,
    /// Optional replacement `page_view`.
    pub page_view: Option<AuthorizationBatchPageView>,
}

/// Builds a valid [`ChainSubstituteBatchPageEntry`].
#[must_use]
pub fn build_chain_substitute_batch_page_entry(
    overrides: ChainSubstituteBatchPageEntryOverrides,
) -> ChainSubstituteBatchPageEntry {
    let bundle = build_seeded_chain_bundle(ChainIdentifier::Base);
    ChainSubstituteBatchPageEntry {
        batch_request: overrides
            .batch_request
            .unwrap_or(bundle.batch_entry.batch_request),
        page_view: overrides.page_view.unwrap_or(bundle.batch_entry.page_view),
    }
}

/// Optional field overrides for [`build_chain_substitute_grant_page_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteGrantPageEntryOverrides {
    /// Optional replacement `asset_root`.
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement `include_closed_requests`.
    pub include_closed_requests: Option<bool>,
    /// Optional replacement `requester_filter`.
    pub requester_filter: Option<Option<PrincipalId>>,
    /// Optional replacement `page_offset`.
    pub page_offset: Option<u32>,
    /// Optional replacement `max_page_items`.
    pub max_page_items: Option<u16>,
    /// Optional replacement `page_view`.
    pub page_view: Option<GrantRequestBatchPageView>,
}

/// Builds a valid [`ChainSubstituteGrantPageEntry`].
#[must_use]
pub fn build_chain_substitute_grant_page_entry(
    overrides: ChainSubstituteGrantPageEntryOverrides,
) -> ChainSubstituteGrantPageEntry {
    let bundle = build_seeded_chain_bundle(ChainIdentifier::Base);
    ChainSubstituteGrantPageEntry {
        asset_root: overrides.asset_root.unwrap_or(bundle.grant_page.asset_root),
        include_closed_requests: overrides
            .include_closed_requests
            .unwrap_or(bundle.grant_page.include_closed_requests),
        requester_filter: overrides
            .requester_filter
            .unwrap_or(bundle.grant_page.requester_filter),
        page_offset: overrides
            .page_offset
            .unwrap_or(bundle.grant_page.page_offset),
        max_page_items: overrides
            .max_page_items
            .unwrap_or(bundle.grant_page.max_page_items),
        page_view: overrides.page_view.unwrap_or(bundle.grant_page.page_view),
    }
}

/// Optional field overrides for [`build_chain_substitute_divergent_overlay`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteDivergentOverlayOverrides {
    /// Optional replacement `target_reference`.
    pub target_reference: Option<SettlementReference>,
    /// Optional replacement `conflicting_evaluation`.
    pub conflicting_evaluation: Option<Option<AuthorizationItemEvaluation>>,
    /// Optional replacement `conflicting_batch_page`.
    pub conflicting_batch_page: Option<Option<AuthorizationBatchPageView>>,
    /// Optional replacement `conflicting_interval_state`.
    pub conflicting_interval_state: Option<Option<EntitlementIntervalStateView>>,
    /// Optional replacement `corrupt_proof_verification`.
    pub corrupt_proof_verification: Option<bool>,
}

/// Builds a valid [`ChainSubstituteDivergentOverlay`].
#[must_use]
pub fn build_chain_substitute_divergent_overlay(
    overrides: ChainSubstituteDivergentOverlayOverrides,
) -> ChainSubstituteDivergentOverlay {
    let bundle = build_seeded_chain_bundle(ChainIdentifier::Base);
    let target_reference = overrides.target_reference.unwrap_or(bundle.head);
    let default_eval = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(build_attempt_context(AttemptContextOverrides {
            settlement_reference: Some(target_reference),
            ..AttemptContextOverrides::default()
        })),
        declared_tau_soft_seconds: Some(DEFAULT_TAU_SOFT_SECONDS),
        valid_until_unix_seconds: Some(None),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: crate::ledger_views::AuthorizationDenialReason::PrincipalNotCurrentHolder,
            active_interval: None,
        }),
    });
    ChainSubstituteDivergentOverlay {
        target_reference,
        conflicting_evaluation: overrides
            .conflicting_evaluation
            .unwrap_or(Some(default_eval)),
        conflicting_batch_page: overrides.conflicting_batch_page.unwrap_or(None),
        conflicting_interval_state: overrides.conflicting_interval_state.unwrap_or(None),
        corrupt_proof_verification: overrides.corrupt_proof_verification.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_chain_substitute_initial_state_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteInitialStateConstructorParamsOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `member_declaration`.
    pub member_declaration: Option<ChainMemberDeclaration>,
    /// Optional replacement `active_posture`.
    pub active_posture: Option<ChainSubstituteActivePosture>,
    /// Optional replacement `tier_timeline`.
    pub tier_timeline: Option<ChainSubstituteTierTimeline>,
    /// Optional replacement `entitlement_lifecycles`.
    pub entitlement_lifecycles: Option<Vec<ChainSubstituteEntitlementLifecycleRecord>>,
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

/// Builds valid seeded [`ChainSubstituteInitialStateConstructorParams`] across `Base` or `Chain_PQ`.
#[must_use]
pub fn build_chain_substitute_initial_state_constructor_params(
    overrides: ChainSubstituteInitialStateConstructorParamsOverrides,
) -> ChainSubstituteInitialStateConstructorParams {
    let chain = overrides
        .member_declaration
        .as_ref()
        .map(ChainMemberDeclaration::identifier)
        .or(overrides.chain_identifier)
        .unwrap_or(ChainIdentifier::Base);
    let bundle = build_seeded_chain_bundle(chain);
    let assets_by_root = overrides
        .assets_by_root
        .unwrap_or_else(|| BTreeMap::from([(bundle.asset_root, bundle.asset_entry)]));
    let aliases_to_root = overrides
        .aliases_to_root
        .unwrap_or_else(|| BTreeMap::from([(bundle.alias_key, bundle.asset_root)]));
    let accounts_by_principal = overrides
        .accounts_by_principal
        .unwrap_or_else(|| BTreeMap::from([(bundle.account_principal, bundle.account_state)]));
    ChainSubstituteInitialStateConstructorParams {
        chain_identifier: overrides.chain_identifier.unwrap_or(chain),
        member_declaration: overrides.member_declaration.unwrap_or(bundle.declaration),
        active_posture: overrides
            .active_posture
            .unwrap_or(ChainSubstituteActivePosture::HealthyCanonical),
        tier_timeline: overrides.tier_timeline.unwrap_or(bundle.timeline),
        entitlement_lifecycles: overrides.entitlement_lifecycles.unwrap_or_default(),
        authorization_evaluations: overrides
            .authorization_evaluations
            .unwrap_or_else(|| vec![bundle.evaluation]),
        authorization_batch_pages: overrides
            .authorization_batch_pages
            .unwrap_or_else(|| vec![bundle.batch_entry]),
        deployments: overrides
            .deployments
            .unwrap_or_else(|| vec![bundle.deployment]),
        assets_by_root,
        aliases_to_root,
        entitlement_views: overrides
            .entitlement_views
            .unwrap_or_else(|| vec![bundle.entitlement_views]),
        grant_request_pages: overrides
            .grant_request_pages
            .unwrap_or_else(|| vec![bundle.grant_page]),
        accounts_by_principal,
        proof_verifications: overrides
            .proof_verifications
            .unwrap_or_else(|| vec![bundle.proof_outcome]),
        archive_envelopes: overrides
            .archive_envelopes
            .unwrap_or_else(|| vec![bundle.archive_envelope]),
        resource_estimates: overrides
            .resource_estimates
            .unwrap_or_else(|| vec![bundle.resource_estimate]),
    }
}

/// Optional field overrides for [`build_valid_chain_substitute_initial_state_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidChainSubstituteInitialStateParamsOverrides {
    /// Optional replacement `posture_binding`.
    pub posture_binding: Option<VerifiedSubstitutePostureBinding>,
}

/// Builds valid [`ValidChainSubstituteInitialStateParams`].
#[must_use]
pub fn build_valid_chain_substitute_initial_state_params(
    overrides: ValidChainSubstituteInitialStateParamsOverrides,
) -> ValidChainSubstituteInitialStateParams {
    ValidChainSubstituteInitialStateParams {
        posture_binding: overrides.posture_binding.unwrap_or_else(|| {
            build_verified_substitute_posture_binding(
                VerifiedSubstitutePostureBindingOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_chain_substitute_initial_state`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainSubstituteInitialStateOverrides {
    /// Optional replacement `chain_identifier`.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `member_declaration`.
    pub member_declaration: Option<ChainMemberDeclaration>,
    /// Optional replacement `active_posture`.
    pub active_posture: Option<ChainSubstituteActivePosture>,
    /// Optional replacement `tier_timeline`.
    pub tier_timeline: Option<ChainSubstituteTierTimeline>,
    /// Optional replacement `entitlement_lifecycles`.
    pub entitlement_lifecycles: Option<Vec<ChainSubstituteEntitlementLifecycleRecord>>,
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

/// Builds a validated [`ChainSubstituteInitialState`] across `Base` or `Chain_PQ`.
#[must_use]
pub fn build_chain_substitute_initial_state(
    overrides: ChainSubstituteInitialStateOverrides,
) -> ChainSubstituteInitialState {
    ChainSubstituteInitialState::try_new(build_chain_substitute_initial_state_constructor_params(
        ChainSubstituteInitialStateConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            member_declaration: overrides.member_declaration,
            active_posture: overrides.active_posture,
            tier_timeline: overrides.tier_timeline,
            entitlement_lifecycles: overrides.entitlement_lifecycles,
            authorization_evaluations: overrides.authorization_evaluations,
            authorization_batch_pages: overrides.authorization_batch_pages,
            deployments: overrides.deployments,
            assets_by_root: overrides.assets_by_root,
            aliases_to_root: overrides.aliases_to_root,
            entitlement_views: overrides.entitlement_views,
            grant_request_pages: overrides.grant_request_pages,
            accounts_by_principal: overrides.accounts_by_principal,
            proof_verifications: overrides.proof_verifications,
            archive_envelopes: overrides.archive_envelopes,
            resource_estimates: overrides.resource_estimates,
        },
    ))
    .expect("built ChainSubstituteInitialStateConstructorParams satisfy initial-state invariants")
}

/// Optional field overrides for [`build_chain_port_substitute_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainPortSubstituteConstructorParamsOverrides {
    /// Optional target chain helper selecting seeded defaults when `initial_state` is omitted.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `initial_state`.
    pub initial_state: Option<ChainSubstituteInitialState>,
}

/// Builds valid [`ChainPortSubstituteConstructorParams`].
#[must_use]
pub fn build_chain_port_substitute_constructor_params(
    overrides: ChainPortSubstituteConstructorParamsOverrides,
) -> ChainPortSubstituteConstructorParams {
    ChainPortSubstituteConstructorParams {
        initial_state: overrides.initial_state.unwrap_or_else(|| {
            build_chain_substitute_initial_state(ChainSubstituteInitialStateOverrides {
                chain_identifier: overrides.chain_identifier,
                ..ChainSubstituteInitialStateOverrides::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_chain_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainPortSubstituteOverrides {
    /// Optional target chain helper selecting seeded `Base` or `Chain_PQ` defaults when `initial_state` is omitted.
    pub chain_identifier: Option<ChainIdentifier>,
    /// Optional replacement `initial_state`.
    pub initial_state: Option<ChainSubstituteInitialState>,
}

/// Builds a real stateful [`ChainPortSubstitute`] instance across `ChainIdentifier::Base` or `ChainIdentifier::ChainPq`.
#[must_use]
pub fn build_chain_port_substitute(overrides: ChainPortSubstituteOverrides) -> ChainPortSubstitute {
    ChainPortSubstitute::new(build_chain_port_substitute_constructor_params(
        ChainPortSubstituteConstructorParamsOverrides {
            chain_identifier: overrides.chain_identifier,
            initial_state: overrides.initial_state,
        },
    ))
}
