//! Boundary `try_new`, infallible `from_valid`, table validators, and accessors for [`ChainSubstituteInitialState`] (`XA-06`, `EC-08`).

use std::collections::BTreeMap;

use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::ChainMemberDeclaration;
use crate::ledger_views::{
    AssetLedgerStateView, AuthorizationItemEvaluation, ChainAccountStateView, ChainIdentifier,
    DeploymentLedgerRecordView,
};

use super::interface::{ChainSubstituteError, ChainSubstituteTable, InternalSubstituteUnitReturn};
use super::interface_state::{
    ChainSubstituteActivePosture, ChainSubstituteAliasKey, ChainSubstituteAssetEntry,
    ChainSubstituteBatchPageEntry, ChainSubstituteInitialState,
    ChainSubstituteInitialStateConstructorParams, ChainSubstituteInitialStateTryNewReturn,
    ChainSubstituteTierTimeline, ValidChainSubstituteInitialStateParams,
    ValidChainSubstituteTierTimelineParams,
};
use super::state::{check_chain_and_id, check_table_cap, validate_active_posture_for_chain};

impl ChainSubstituteInitialState {
    /// Validates uniform chain/ID, posture binding, duplicate-free bounded tables, and seeded alias target roots.
    pub fn try_new(
        params: ChainSubstituteInitialStateConstructorParams,
    ) -> ChainSubstituteInitialStateTryNewReturn {
        let expected_chain = params.chain_identifier;
        if params.member_declaration.identifier() != expected_chain {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain,
                actual_chain: params.member_declaration.identifier(),
            });
        }
        let expected_chain_id = params
            .member_declaration
            .service_capabilities()
            .caip2_chain_id()
            .chain_id();
        if params.tier_timeline.chain_identifier() != expected_chain {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain,
                actual_chain: params.tier_timeline.chain_identifier(),
            });
        }
        if params.tier_timeline.chain_id_number() != expected_chain_id {
            return Err(ChainSubstituteError::ChainIdNumberMismatch {
                expected_chain_id,
                actual_chain_id: params.tier_timeline.chain_id_number(),
            });
        }
        validate_active_posture_for_chain(
            expected_chain,
            expected_chain_id,
            &params.active_posture,
        )?;
        validate_initial_tables(expected_chain, expected_chain_id, &params)?;

        Ok(Self {
            chain_identifier: expected_chain,
            member_declaration: params.member_declaration,
            active_posture: params.active_posture,
            tier_timeline: params.tier_timeline,
            entitlement_lifecycles: params.entitlement_lifecycles,
            authorization_evaluations: params.authorization_evaluations,
            authorization_batch_pages: params.authorization_batch_pages,
            deployments: params.deployments,
            assets_by_root: params.assets_by_root,
            aliases_to_root: params.aliases_to_root,
            entitlement_views: params.entitlement_views,
            grant_request_pages: params.grant_request_pages,
            accounts_by_principal: params.accounts_by_principal,
            proof_verifications: params.proof_verifications,
            archive_envelopes: params.archive_envelopes,
            resource_estimates: params.resource_estimates,
        })
    }

    /// Infallibly constructs an empty-table initial state from a [`super::VerifiedSubstitutePostureBinding`].
    #[must_use]
    pub fn from_valid(params: ValidChainSubstituteInitialStateParams) -> Self {
        let binding = params.posture_binding;
        let chain_identifier = binding.verified_head.chain_identifier();
        let member_declaration = binding.verified_head.member_declaration.clone();
        let active_posture = binding.active_posture;
        let tier_timeline =
            ChainSubstituteTierTimeline::from_valid(ValidChainSubstituteTierTimelineParams {
                verified_head: binding.verified_head,
            });
        Self {
            chain_identifier,
            member_declaration,
            active_posture,
            tier_timeline,
            entitlement_lifecycles: Vec::new(),
            authorization_evaluations: Vec::new(),
            authorization_batch_pages: Vec::new(),
            deployments: Vec::new(),
            assets_by_root: BTreeMap::new(),
            aliases_to_root: BTreeMap::new(),
            entitlement_views: Vec::new(),
            grant_request_pages: Vec::new(),
            accounts_by_principal: BTreeMap::new(),
            proof_verifications: Vec::new(),
            archive_envelopes: Vec::new(),
            resource_estimates: Vec::new(),
        }
    }

    /// Returns `chain_identifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }
    /// Borrows `member_declaration`.
    #[must_use]
    pub const fn member_declaration(&self) -> &ChainMemberDeclaration {
        &self.member_declaration
    }
    /// Borrows `active_posture`.
    #[must_use]
    pub const fn active_posture(&self) -> &ChainSubstituteActivePosture {
        &self.active_posture
    }
    /// Borrows `tier_timeline`.
    #[must_use]
    pub const fn tier_timeline(&self) -> &ChainSubstituteTierTimeline {
        &self.tier_timeline
    }
    /// Borrows `assets_by_root`.
    #[must_use]
    pub const fn assets_by_root(&self) -> &BTreeMap<MerkleRoot, ChainSubstituteAssetEntry> {
        &self.assets_by_root
    }
    /// Borrows `aliases_to_root`.
    #[must_use]
    pub const fn aliases_to_root(&self) -> &BTreeMap<ChainSubstituteAliasKey, MerkleRoot> {
        &self.aliases_to_root
    }
    /// Borrows `accounts_by_principal`.
    #[must_use]
    pub const fn accounts_by_principal(&self) -> &BTreeMap<PrincipalId, ChainAccountStateView> {
        &self.accounts_by_principal
    }
}

fn validate_initial_tables(
    expected_chain: ChainIdentifier,
    expected_chain_id: u64,
    p: &ChainSubstituteInitialStateConstructorParams,
) -> InternalSubstituteUnitReturn {
    check_table_cap(
        ChainSubstituteTable::EntitlementLifecycle,
        p.entitlement_lifecycles.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::AuthorizationEvaluation,
        p.authorization_evaluations.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::AuthorizationBatchPage,
        p.authorization_batch_pages.len(),
    )?;
    check_table_cap(ChainSubstituteTable::DeploymentRecord, p.deployments.len())?;
    check_table_cap(ChainSubstituteTable::AssetByRoot, p.assets_by_root.len())?;
    check_table_cap(ChainSubstituteTable::AliasToRoot, p.aliases_to_root.len())?;
    check_table_cap(
        ChainSubstituteTable::EntitlementView,
        p.entitlement_views.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::GrantRequestPage,
        p.grant_request_pages.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::AccountByPrincipal,
        p.accounts_by_principal.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::ProofVerification,
        p.proof_verifications.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::ArchiveEnvelope,
        p.archive_envelopes.len(),
    )?;
    check_table_cap(
        ChainSubstituteTable::ResourceEstimate,
        p.resource_estimates.len(),
    )?;

    for (i, rec) in p.entitlement_lifecycles.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            rec.observed_at_reference(),
        )?;
        for other in p.entitlement_lifecycles.iter().skip(i.saturating_add(1)) {
            if rec.entitlement_contract() == other.entitlement_contract()
                && rec.entitlement_id() == other.entitlement_id()
            {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::EntitlementLifecycle,
                });
            }
        }
    }
    validate_eval_and_deploy_tables(
        expected_chain,
        expected_chain_id,
        &p.authorization_evaluations,
        &p.authorization_batch_pages,
        &p.deployments,
    )?;
    validate_asset_entitlement_and_proof_tables(expected_chain, expected_chain_id, p)?;
    Ok(())
}

pub(super) fn validate_eval_and_deploy_tables(
    expected_chain: ChainIdentifier,
    expected_chain_id: u64,
    evals: &[AuthorizationItemEvaluation],
    batch_pages: &[ChainSubstituteBatchPageEntry],
    deployments: &[DeploymentLedgerRecordView],
) -> InternalSubstituteUnitReturn {
    for (i, ev) in evals.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            ev.attempt_context().settlement_reference(),
        )?;
        for other in evals.iter().skip(i.saturating_add(1)) {
            if ev.attempt_context() == other.attempt_context() {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::AuthorizationEvaluation,
                });
            }
        }
    }
    for (i, bp) in batch_pages.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            bp.batch_request.settlement_reference(),
        )?;
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            bp.page_view.settlement_reference(),
        )?;
        for other in batch_pages.iter().skip(i.saturating_add(1)) {
            if bp.batch_request == other.batch_request {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::AuthorizationBatchPage,
                });
            }
        }
    }
    for (i, dep) in deployments.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            dep.settlement_reference(),
        )?;
        for other in deployments.iter().skip(i.saturating_add(1)) {
            if dep.settlement_reference() == other.settlement_reference()
                && dep.deployment_id() == other.deployment_id()
            {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::DeploymentRecord,
                });
            }
        }
    }
    Ok(())
}

fn validate_asset_entitlement_and_proof_tables(
    expected_chain: ChainIdentifier,
    expected_chain_id: u64,
    p: &ChainSubstituteInitialStateConstructorParams,
) -> InternalSubstituteUnitReturn {
    for (root, entry) in &p.assets_by_root {
        let asset_state: &AssetLedgerStateView = &entry.asset_state;
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            asset_state.settlement_reference(),
        )?;
        if asset_state.asset_root() != root {
            return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                table: ChainSubstituteTable::AssetByRoot,
            });
        }
    }
    for target_root in p.aliases_to_root.values() {
        if !p.assets_by_root.contains_key(target_root) {
            return Err(ChainSubstituteError::UnseededAliasTargetRoot);
        }
    }
    for (i, ev) in p.entitlement_views.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            ev.interval_state.settlement_reference(),
        )?;
        for other in p.entitlement_views.iter().skip(i.saturating_add(1)) {
            if ev.interval_state.settlement_reference()
                == other.interval_state.settlement_reference()
                && ev.interval_state.entitlement_contract()
                    == other.interval_state.entitlement_contract()
                && ev.interval_state.entitlement_id() == other.interval_state.entitlement_id()
                && ev.interval_state.active_interval() == other.interval_state.active_interval()
            {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::EntitlementView,
                });
            }
        }
    }
    for (i, gp) in p.grant_request_pages.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            gp.page_view.settlement_reference(),
        )?;
        for other in p.grant_request_pages.iter().skip(i.saturating_add(1)) {
            if gp.page_view.settlement_reference() == other.page_view.settlement_reference()
                && gp.asset_root == other.asset_root
                && gp.include_closed_requests == other.include_closed_requests
                && gp.requester_filter == other.requester_filter
                && gp.page_offset == other.page_offset
                && gp.max_page_items == other.max_page_items
            {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::GrantRequestPage,
                });
            }
        }
    }
    for (principal, acct) in &p.accounts_by_principal {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            acct.settlement_reference(),
        )?;
        if acct.account_principal() != principal {
            return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                table: ChainSubstituteTable::AccountByPrincipal,
            });
        }
    }
    for (i, proof) in p.proof_verifications.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            &proof.settlement_reference(),
        )?;
        for other in p.proof_verifications.iter().skip(i.saturating_add(1)) {
            if proof.settlement_reference() == other.settlement_reference() {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::ProofVerification,
                });
            }
        }
    }
    for (i, env) in p.archive_envelopes.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            env.settlement_reference(),
        )?;
        for other in p.archive_envelopes.iter().skip(i.saturating_add(1)) {
            if env.lookup_key() == other.lookup_key() {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::ArchiveEnvelope,
                });
            }
        }
    }
    for (i, est) in p.resource_estimates.iter().enumerate() {
        check_chain_and_id(
            expected_chain,
            expected_chain_id,
            est.settlement_reference(),
        )?;
        for other in p.resource_estimates.iter().skip(i.saturating_add(1)) {
            if est.settlement_reference() == other.settlement_reference() {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::ResourceEstimate,
                });
            }
        }
    }
    Ok(())
}
