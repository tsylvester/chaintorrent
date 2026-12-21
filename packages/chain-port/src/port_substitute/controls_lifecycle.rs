//! `EC-08` lifecycle transition and bounded multi-table ledger upsert implementations for [`ChainPortSubstitute`].

use crate::ledger_views::{
    AuthorizationDecision, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluation, ReferenceTierInspectionView,
};

use super::controls::{checked_inc, lock_state, upsert_eval};
use super::interface::{
    ChainSubstituteError, ChainSubstituteTable, ChainSubstituteTransferStage,
    SettlementTierFinalitySplit,
};
use super::interface_controls::{
    ApplyLifecycleTransitionParams, ApplyLifecycleTransitionPayload,
    ApplyLifecycleTransitionReturn, ApplyLifecycleTransitionSuccessReturn,
    UpsertLedgerRecordsParams, UpsertLedgerRecordsPayload, UpsertLedgerRecordsReturn,
    UpsertLedgerRecordsSuccessReturn,
};
use super::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteMutableState, ChainSubstituteBatchPageEntry,
    ChainSubstituteEntitlementLifecycleRecord,
    ChainSubstituteEntitlementLifecycleRecordConstructorParams,
    ChainSubstituteEntitlementViewsEntry,
};
use super::state::{check_chain_and_id, check_table_cap, eval_denial_reason};
use super::state_initial::validate_eval_and_deploy_tables;

impl ChainPortSubstitute {
    /// Applies `EC-08` pre-`Hard` transfer stop, irreversible `Hard` destruction, or device-signer revocation transitions (`EC-08`).
    pub fn apply_entitlement_or_device_lifecycle(
        &self,
        params: ApplyLifecycleTransitionParams,
        payload: ApplyLifecycleTransitionPayload,
    ) -> ApplyLifecycleTransitionReturn {
        if params.expected_chain != self.chain_identifier {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain: self.chain_identifier,
                actual_chain: params.expected_chain,
            });
        }
        let mut guard = lock_state(self);
        let expected_chain_id = guard.tier_timeline.chain_id_number;
        match payload {
            ApplyLifecycleTransitionPayload::ObservePreHardOutboundTransfer {
                observed_at_reference,
                denied_evaluation,
                updated_batch_page,
                updated_entitlement_views,
            } => {
                check_chain_and_id(
                    self.chain_identifier,
                    expected_chain_id,
                    &observed_at_reference,
                )?;
                let ctx = denied_evaluation.attempt_context();
                let contract = ctx.entitlement_contract().clone();
                let ent_id = ctx.entitlement_id().clone();
                let prior_idx = guard
                    .entitlement_lifecycles
                    .iter()
                    .position(|r| r.entitlement_contract == contract && r.entitlement_id == ent_id);
                if let Some(idx) = prior_idx
                    && guard.entitlement_lifecycles[idx].stage
                        == ChainSubstituteTransferStage::FinalizedAtHardDestroy
                {
                    return Err(ChainSubstituteError::InvalidTransferStageProgression {
                        from_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                        attempted_stage: ChainSubstituteTransferStage::ObservedPreHardStop,
                        observed_tier: observed_at_reference.settlement_tier(),
                    });
                }
                let backup = prior_idx
                    .and_then(|idx| {
                        let prev = &guard.entitlement_lifecycles[idx];
                        if prev.active_evaluation.decision() == AuthorizationDecision::Authorized {
                            Some(prev.active_evaluation.clone())
                        } else {
                            prev.pre_hard_authorized_backup.clone()
                        }
                    })
                    .or_else(|| {
                        guard
                            .authorization_evaluations
                            .iter()
                            .find(|e| {
                                e.attempt_context().entitlement_contract() == &contract
                                    && e.attempt_context().entitlement_id() == &ent_id
                                    && e.decision() == AuthorizationDecision::Authorized
                            })
                            .cloned()
                    });
                let new_rec = ChainSubstituteEntitlementLifecycleRecord::try_new(
                    ChainSubstituteEntitlementLifecycleRecordConstructorParams {
                        chain_identifier: self.chain_identifier,
                        entitlement_contract: contract,
                        entitlement_id: ent_id,
                        stage: ChainSubstituteTransferStage::ObservedPreHardStop,
                        observed_at_reference,
                        hard_destruction_reference: None,
                        active_evaluation: *denied_evaluation.clone(),
                        pre_hard_authorized_backup: backup,
                    },
                )?;
                let updated = apply_lifecycle_record_and_side_tables(
                    &mut guard,
                    prior_idx,
                    new_rec,
                    *denied_evaluation,
                    None,
                    updated_batch_page,
                    updated_entitlement_views,
                )?;
                Ok(ApplyLifecycleTransitionSuccessReturn {
                    active_transfer_stage: Some(ChainSubstituteTransferStage::ObservedPreHardStop),
                    revoked_handshake_key: None,
                    updated_record_count: updated,
                })
            }
            ApplyLifecycleTransitionPayload::FinalizeOutboundTransferAtHard {
                observed_at_reference,
                hard_destruction_reference,
                updated_canonical_inspection,
                denied_evaluation,
                updated_batch_page,
                updated_entitlement_views,
            } => {
                check_chain_and_id(
                    self.chain_identifier,
                    expected_chain_id,
                    &observed_at_reference,
                )?;
                check_chain_and_id(
                    self.chain_identifier,
                    expected_chain_id,
                    &hard_destruction_reference,
                )?;
                let ctx = denied_evaluation.attempt_context();
                let contract = ctx.entitlement_contract().clone();
                let ent_id = ctx.entitlement_id().clone();
                let prior_idx = guard
                    .entitlement_lifecycles
                    .iter()
                    .position(|r| r.entitlement_contract == contract && r.entitlement_id == ent_id);
                let from_stage = prior_idx.map_or(
                    ChainSubstituteTransferStage::ActiveHolderAuthorized,
                    |idx| guard.entitlement_lifecycles[idx].stage,
                );
                match SettlementTierFinalitySplit::from_settlement_tier(
                    observed_at_reference.settlement_tier(),
                ) {
                    SettlementTierFinalitySplit::Finalized(_) => {}
                    SettlementTierFinalitySplit::PreHard(_) => {
                        return Err(ChainSubstituteError::InvalidTransferStageProgression {
                            from_stage,
                            attempted_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                            observed_tier: observed_at_reference.settlement_tier(),
                        });
                    }
                }
                if let Some(ref insp) = updated_canonical_inspection {
                    check_chain_and_id(
                        self.chain_identifier,
                        expected_chain_id,
                        insp.read_reference(),
                    )?;
                    if insp.hard_destruction_reference()
                        != Some(hard_destruction_reference.as_ref())
                    {
                        return Err(ChainSubstituteError::InspectionReferenceMismatch {
                            expected_height: hard_destruction_reference.block_height(),
                            actual_height: insp.read_reference().block_height(),
                        });
                    }
                }
                let new_rec = ChainSubstituteEntitlementLifecycleRecord::try_new(
                    ChainSubstituteEntitlementLifecycleRecordConstructorParams {
                        chain_identifier: self.chain_identifier,
                        entitlement_contract: contract,
                        entitlement_id: ent_id,
                        stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                        observed_at_reference,
                        hard_destruction_reference: Some(*hard_destruction_reference),
                        active_evaluation: *denied_evaluation.clone(),
                        pre_hard_authorized_backup: None,
                    },
                )?;
                let updated = apply_lifecycle_record_and_side_tables(
                    &mut guard,
                    prior_idx,
                    new_rec,
                    *denied_evaluation,
                    updated_canonical_inspection,
                    updated_batch_page,
                    updated_entitlement_views,
                )?;
                Ok(ApplyLifecycleTransitionSuccessReturn {
                    active_transfer_stage: Some(
                        ChainSubstituteTransferStage::FinalizedAtHardDestroy,
                    ),
                    revoked_handshake_key: None,
                    updated_record_count: updated,
                })
            }
            ApplyLifecycleTransitionPayload::RevokeAccountDeviceSigner {
                account_state,
                revoked_handshake_key,
                denied_evaluation,
            } => {
                check_chain_and_id(
                    self.chain_identifier,
                    expected_chain_id,
                    account_state.settlement_reference(),
                )?;
                let has_revoked_entry = account_state.device_signers().iter().any(|signer| {
                    signer.handshake_key_commitment() == &revoked_handshake_key
                        && !signer.is_currently_active()
                        && signer.revoked_at_unix_seconds().is_some()
                });
                if !has_revoked_entry {
                    return Err(ChainSubstituteError::RevokedDeviceMissingInAccountState);
                }
                if let Some(ref ev) = denied_evaluation {
                    check_chain_and_id(
                        self.chain_identifier,
                        expected_chain_id,
                        ev.attempt_context().settlement_reference(),
                    )?;
                    if !matches!(
                        ev.outcome(),
                        AuthorizationEvaluationOutcome::Denied {
                            reason: AuthorizationDenialReason::HandshakeKeyNotAdmitted,
                            ..
                        }
                    ) {
                        return Err(ChainSubstituteError::EvaluationStageMismatch {
                            stage: ChainSubstituteTransferStage::ActiveHolderAuthorized,
                            decision: ev.decision(),
                            denial_reason: eval_denial_reason(ev),
                            reached_hard_destruction_tier: ev
                                .attempt_context()
                                .settlement_reference()
                                .has_reached_hard_destruction_tier(),
                        });
                    }
                }
                let acct_key = account_state.account_principal().clone();
                if !guard.accounts_by_principal.contains_key(&acct_key) {
                    let next_len = checked_inc(
                        guard.accounts_by_principal.len(),
                        ChainSubstituteTable::AccountByPrincipal,
                    )?;
                    check_table_cap(ChainSubstituteTable::AccountByPrincipal, next_len)?;
                }
                guard.accounts_by_principal.insert(acct_key, *account_state);
                let mut count = 1_usize;
                if let Some(ev) = denied_evaluation {
                    upsert_eval(&mut guard.authorization_evaluations, *ev)?;
                    count = checked_inc(count, ChainSubstituteTable::AuthorizationEvaluation)?;
                }
                Ok(ApplyLifecycleTransitionSuccessReturn {
                    active_transfer_stage: None,
                    revoked_handshake_key: Some(revoked_handshake_key),
                    updated_record_count: count,
                })
            }
        }
    }

    /// Validates and atomically upserts bounded ledger records across all substitute tables.
    pub fn upsert_ledger_records(
        &self,
        params: UpsertLedgerRecordsParams,
        payload: UpsertLedgerRecordsPayload,
    ) -> UpsertLedgerRecordsReturn {
        if params.expected_chain != self.chain_identifier {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain: self.chain_identifier,
                actual_chain: params.expected_chain,
            });
        }
        let mut guard = lock_state(self);
        let expected_chain_id = guard.tier_timeline.chain_id_number;
        validate_eval_and_deploy_tables(
            self.chain_identifier,
            expected_chain_id,
            &payload.authorization_evaluations,
            &payload.authorization_batch_pages,
            &payload.deployments,
        )?;
        for (root, entry) in &payload.assets_by_root {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                entry.asset_state.settlement_reference(),
            )?;
            if entry.asset_state.asset_root() != root {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::AssetByRoot,
                });
            }
        }
        for target_root in payload.aliases_to_root.values() {
            if !guard.assets_by_root.contains_key(target_root)
                && !payload.assets_by_root.contains_key(target_root)
            {
                return Err(ChainSubstituteError::UnseededAliasTargetRoot);
            }
        }
        for ev in &payload.entitlement_views {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                ev.interval_state.settlement_reference(),
            )?;
        }
        for gp in &payload.grant_request_pages {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                gp.page_view.settlement_reference(),
            )?;
        }
        for (principal, acct) in &payload.accounts_by_principal {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                acct.settlement_reference(),
            )?;
            if acct.account_principal() != principal {
                return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                    table: ChainSubstituteTable::AccountByPrincipal,
                });
            }
        }
        for pr in &payload.proof_verifications {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                &pr.settlement_reference(),
            )?;
        }
        for arch in &payload.archive_envelopes {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                arch.settlement_reference(),
            )?;
        }
        for est in &payload.resource_estimates {
            check_chain_and_id(
                self.chain_identifier,
                expected_chain_id,
                est.settlement_reference(),
            )?;
        }

        let upserted = apply_upsert_batch(&mut guard, payload)?;
        Ok(UpsertLedgerRecordsSuccessReturn {
            upserted_record_count: upserted,
        })
    }
}

fn upsert_vec_item<T>(
    table: &mut Vec<T>,
    table_id: ChainSubstituteTable,
    item: T,
    matches_key: impl Fn(&T, &T) -> bool,
) -> Result<(), ChainSubstituteError> {
    if let Some(ex) = table.iter_mut().find(|e| matches_key(e, &item)) {
        *ex = item;
        return Ok(());
    }
    let next = checked_inc(table.len(), table_id)?;
    check_table_cap(table_id, next)?;
    table.push(item);
    Ok(())
}

fn apply_upsert_batch(
    guard: &mut ChainPortSubstituteMutableState,
    payload: UpsertLedgerRecordsPayload,
) -> Result<usize, ChainSubstituteError> {
    let mut upserted = 0_usize;
    for ev in payload.authorization_evaluations {
        upsert_eval(&mut guard.authorization_evaluations, ev)?;
        upserted = checked_inc(upserted, ChainSubstituteTable::AuthorizationEvaluation)?;
    }
    for bp in payload.authorization_batch_pages {
        upsert_vec_item(
            &mut guard.authorization_batch_pages,
            ChainSubstituteTable::AuthorizationBatchPage,
            bp,
            |a, b| a.batch_request == b.batch_request,
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::AuthorizationBatchPage)?;
    }
    for dep in payload.deployments {
        upsert_vec_item(
            &mut guard.deployments,
            ChainSubstituteTable::DeploymentRecord,
            dep,
            |a, b| {
                a.settlement_reference() == b.settlement_reference()
                    && a.deployment_id() == b.deployment_id()
            },
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::DeploymentRecord)?;
    }
    for (root, entry) in payload.assets_by_root {
        if !guard.assets_by_root.contains_key(&root) {
            let next = checked_inc(
                guard.assets_by_root.len(),
                ChainSubstituteTable::AssetByRoot,
            )?;
            check_table_cap(ChainSubstituteTable::AssetByRoot, next)?;
        }
        guard.assets_by_root.insert(root, entry);
        upserted = checked_inc(upserted, ChainSubstituteTable::AssetByRoot)?;
    }
    for (alias, root) in payload.aliases_to_root {
        if !guard.aliases_to_root.contains_key(&alias) {
            let next = checked_inc(
                guard.aliases_to_root.len(),
                ChainSubstituteTable::AliasToRoot,
            )?;
            check_table_cap(ChainSubstituteTable::AliasToRoot, next)?;
        }
        guard.aliases_to_root.insert(alias, root);
        upserted = checked_inc(upserted, ChainSubstituteTable::AliasToRoot)?;
    }
    for ev in payload.entitlement_views {
        upsert_vec_item(
            &mut guard.entitlement_views,
            ChainSubstituteTable::EntitlementView,
            ev,
            |a, b| {
                a.interval_state.settlement_reference() == b.interval_state.settlement_reference()
                    && a.interval_state.entitlement_contract()
                        == b.interval_state.entitlement_contract()
                    && a.interval_state.entitlement_id() == b.interval_state.entitlement_id()
                    && a.interval_state.active_interval() == b.interval_state.active_interval()
            },
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::EntitlementView)?;
    }
    for gp in payload.grant_request_pages {
        upsert_vec_item(
            &mut guard.grant_request_pages,
            ChainSubstituteTable::GrantRequestPage,
            gp,
            |a, b| {
                a.page_view.settlement_reference() == b.page_view.settlement_reference()
                    && a.asset_root == b.asset_root
                    && a.include_closed_requests == b.include_closed_requests
                    && a.requester_filter == b.requester_filter
                    && a.page_offset == b.page_offset
                    && a.max_page_items == b.max_page_items
            },
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::GrantRequestPage)?;
    }
    for (principal, acct) in payload.accounts_by_principal {
        if !guard.accounts_by_principal.contains_key(&principal) {
            let next = checked_inc(
                guard.accounts_by_principal.len(),
                ChainSubstituteTable::AccountByPrincipal,
            )?;
            check_table_cap(ChainSubstituteTable::AccountByPrincipal, next)?;
        }
        guard.accounts_by_principal.insert(principal, acct);
        upserted = checked_inc(upserted, ChainSubstituteTable::AccountByPrincipal)?;
    }
    for pr in payload.proof_verifications {
        upsert_vec_item(
            &mut guard.proof_verifications,
            ChainSubstituteTable::ProofVerification,
            pr,
            |a, b| a.settlement_reference() == b.settlement_reference(),
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::ProofVerification)?;
    }
    for arch in payload.archive_envelopes {
        upsert_vec_item(
            &mut guard.archive_envelopes,
            ChainSubstituteTable::ArchiveEnvelope,
            arch,
            |a, b| a.lookup_key() == b.lookup_key(),
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::ArchiveEnvelope)?;
    }
    for est in payload.resource_estimates {
        upsert_vec_item(
            &mut guard.resource_estimates,
            ChainSubstituteTable::ResourceEstimate,
            est,
            |a, b| a.settlement_reference() == b.settlement_reference(),
        )?;
        upserted = checked_inc(upserted, ChainSubstituteTable::ResourceEstimate)?;
    }
    Ok(upserted)
}

fn apply_lifecycle_record_and_side_tables(
    guard: &mut ChainPortSubstituteMutableState,
    prior_idx: Option<usize>,
    new_rec: ChainSubstituteEntitlementLifecycleRecord,
    denied_eval: AuthorizationItemEvaluation,
    updated_canonical_inspection: Option<Box<ReferenceTierInspectionView>>,
    updated_batch_page: Option<Box<ChainSubstituteBatchPageEntry>>,
    updated_entitlement_views: Option<Box<ChainSubstituteEntitlementViewsEntry>>,
) -> Result<usize, ChainSubstituteError> {
    if let Some(idx) = prior_idx {
        guard.entitlement_lifecycles[idx] = new_rec;
    } else {
        let next_len = checked_inc(
            guard.entitlement_lifecycles.len(),
            ChainSubstituteTable::EntitlementLifecycle,
        )?;
        check_table_cap(ChainSubstituteTable::EntitlementLifecycle, next_len)?;
        guard.entitlement_lifecycles.push(new_rec);
    }
    let mut updated = 1_usize;
    upsert_eval(&mut guard.authorization_evaluations, denied_eval)?;
    updated = checked_inc(updated, ChainSubstituteTable::AuthorizationEvaluation)?;
    if let Some(insp) = updated_canonical_inspection {
        upsert_vec_item(
            &mut guard.tier_timeline.canonical_inspections,
            ChainSubstituteTable::CanonicalInspection,
            *insp,
            |a, b| a.read_reference() == b.read_reference(),
        )?;
        updated = checked_inc(updated, ChainSubstituteTable::CanonicalInspection)?;
    }
    if let Some(bp) = updated_batch_page {
        upsert_vec_item(
            &mut guard.authorization_batch_pages,
            ChainSubstituteTable::AuthorizationBatchPage,
            *bp,
            |a, b| a.batch_request == b.batch_request,
        )?;
        updated = checked_inc(updated, ChainSubstituteTable::AuthorizationBatchPage)?;
    }
    if let Some(ev) = updated_entitlement_views {
        upsert_vec_item(
            &mut guard.entitlement_views,
            ChainSubstituteTable::EntitlementView,
            *ev,
            |a, b| {
                a.interval_state.settlement_reference() == b.interval_state.settlement_reference()
                    && a.interval_state.entitlement_contract()
                        == b.interval_state.entitlement_contract()
                    && a.interval_state.entitlement_id() == b.interval_state.entitlement_id()
                    && a.interval_state.active_interval() == b.interval_state.active_interval()
            },
        )?;
        updated = checked_inc(updated, ChainSubstituteTable::EntitlementView)?;
    }
    Ok(updated)
}
