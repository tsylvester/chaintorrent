//! Constructor, metadata accessors, posture configuration, and tier-progression / pre-`Hard` reorg controls for [`ChainPortSubstitute`] (`XA-06`, `EC-08`).

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::ledger_views::{AuthorizationItemEvaluation, ChainIdentifier};

use super::interface::{
    ChainSubstituteEndpointHealth, ChainSubstituteError, ChainSubstituteTable,
    ChainSubstituteTransferStage, MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE,
};
use super::interface_controls::{
    AdvanceTierOrReorgParams, AdvanceTierOrReorgPayload, AdvanceTierOrReorgReturn,
    AdvanceTierOrReorgSuccessReturn, ConfigureEndpointPostureParams,
    ConfigureEndpointPosturePayload, ConfigureEndpointPostureReturn,
    ConfigureEndpointPostureSuccessReturn,
};
use super::interface_state::{
    ChainPortSubstitute, ChainPortSubstituteConstructorParams, ChainPortSubstituteMutableState,
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
};
use super::state::{
    check_chain_and_id, check_table_cap, validate_active_posture_for_chain,
    validate_monotonic_tier_heads,
};

pub(super) fn lock_state(
    sub: &ChainPortSubstitute,
) -> MutexGuard<'_, ChainPortSubstituteMutableState> {
    sub.state.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn checked_inc(
    counter: usize,
    table: ChainSubstituteTable,
) -> Result<usize, ChainSubstituteError> {
    counter
        .checked_add(1)
        .ok_or(ChainSubstituteError::TableCapacityExceeded {
            table,
            actual_count: usize::MAX,
            max_count: MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE,
        })
}

pub(super) fn upsert_eval(
    table: &mut Vec<AuthorizationItemEvaluation>,
    eval: AuthorizationItemEvaluation,
) -> Result<(), ChainSubstituteError> {
    if let Some(existing) = table
        .iter_mut()
        .find(|e| e.attempt_context() == eval.attempt_context())
    {
        *existing = eval;
        return Ok(());
    }
    let next_len = checked_inc(table.len(), ChainSubstituteTable::AuthorizationEvaluation)?;
    check_table_cap(ChainSubstituteTable::AuthorizationEvaluation, next_len)?;
    table.push(eval);
    Ok(())
}

impl ChainPortSubstitute {
    /// Infallibly constructs a live stateful `ChainPortSubstitute` from a validated [`super::ChainSubstituteInitialState`].
    #[must_use]
    pub fn new(params: ChainPortSubstituteConstructorParams) -> Self {
        let init = params.initial_state;
        Self {
            chain_identifier: init.chain_identifier,
            state: Mutex::new(ChainPortSubstituteMutableState {
                member_declaration: init.member_declaration,
                active_posture: init.active_posture,
                tier_timeline: init.tier_timeline,
                entitlement_lifecycles: init.entitlement_lifecycles,
                authorization_evaluations: init.authorization_evaluations,
                authorization_batch_pages: init.authorization_batch_pages,
                deployments: init.deployments,
                assets_by_root: init.assets_by_root,
                aliases_to_root: init.aliases_to_root,
                entitlement_views: init.entitlement_views,
                grant_request_pages: init.grant_request_pages,
                accounts_by_principal: init.accounts_by_principal,
                proof_verifications: init.proof_verifications,
                archive_envelopes: init.archive_envelopes,
                resource_estimates: init.resource_estimates,
            }),
        }
    }

    /// Projects the substitute's immutable [`ChainIdentifier`] (`Base` vs `ChainPq`).
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }

    /// Projects the currently active [`ChainSubstituteEndpointHealth`] synchronously, recovering poisoned guards.
    #[must_use]
    pub fn endpoint_health(&self) -> ChainSubstituteEndpointHealth {
        let guard = lock_state(self);
        guard.active_posture.health_mode()
    }

    /// Atomically validates and switches `active_posture` inside a synchronous lock block (`XA-06`).
    pub fn configure_endpoint_posture(
        &self,
        params: ConfigureEndpointPostureParams,
        payload: ConfigureEndpointPosturePayload,
    ) -> ConfigureEndpointPostureReturn {
        if params.expected_chain != self.chain_identifier {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain: self.chain_identifier,
                actual_chain: params.expected_chain,
            });
        }
        let mut guard = lock_state(self);
        let expected_chain_id = guard
            .member_declaration
            .service_capabilities()
            .caip2_chain_id()
            .chain_id();
        validate_active_posture_for_chain(
            self.chain_identifier,
            expected_chain_id,
            &payload.posture,
        )?;
        let active_health = payload.posture.health_mode();
        guard.active_posture = payload.posture;
        Ok(ConfigureEndpointPostureSuccessReturn { active_health })
    }

    /// Advances canonical settlement-tier heads monotonically or supersedes a pre-`Hard` reference while rolling back pre-`Hard` outbound transfers (`XA-06`, `EC-08`).
    pub fn advance_tier_or_reorg(
        &self,
        params: AdvanceTierOrReorgParams,
        payload: AdvanceTierOrReorgPayload,
    ) -> AdvanceTierOrReorgReturn {
        if params.expected_chain != self.chain_identifier {
            return Err(ChainSubstituteError::ChainIdentityMismatch {
                expected_chain: self.chain_identifier,
                actual_chain: params.expected_chain,
            });
        }
        let mut guard = lock_state(self);
        let expected_chain_id = guard.tier_timeline.chain_id_number;
        match payload {
            AdvanceTierOrReorgPayload::AdvanceCanonicalHead {
                new_head,
                canonical_inspection,
            } => {
                check_chain_and_id(self.chain_identifier, expected_chain_id, &new_head)?;
                if canonical_inspection.read_reference() != &new_head {
                    return Err(ChainSubstituteError::InspectionReferenceMismatch {
                        expected_height: new_head.block_height(),
                        actual_height: canonical_inspection.read_reference().block_height(),
                    });
                }
                if guard
                    .tier_timeline
                    .superseded_reorgs
                    .iter()
                    .any(|r| r.superseded_reference() == &new_head)
                {
                    return Err(ChainSubstituteError::TimelineCanonicalSupersededConflict {
                        block_height: new_head.block_height(),
                    });
                }
                let tier = new_head.settlement_tier();
                if let Some(current) = guard.tier_timeline.tier_heads.get(&tier)
                    && (new_head.block_height() < current.block_height()
                        || new_head.block_timestamp_unix_seconds()
                            < current.block_timestamp_unix_seconds())
                {
                    return Err(ChainSubstituteError::BackwardHeadProgressionRefused {
                        current_height: current.block_height(),
                        current_tier: current.settlement_tier(),
                        proposed_height: new_head.block_height(),
                        proposed_tier: tier,
                    });
                }
                let mut proposed_heads = guard.tier_timeline.tier_heads.clone();
                proposed_heads.insert(tier, new_head);
                validate_monotonic_tier_heads(&proposed_heads)?;
                let existing_insp_idx = guard
                    .tier_timeline
                    .canonical_inspections
                    .iter()
                    .position(|c| c.read_reference() == &new_head);
                if existing_insp_idx.is_none() {
                    let next_len = checked_inc(
                        guard.tier_timeline.canonical_inspections.len(),
                        ChainSubstituteTable::CanonicalInspection,
                    )?;
                    check_table_cap(ChainSubstituteTable::CanonicalInspection, next_len)?;
                }
                guard.tier_timeline.tier_heads = proposed_heads;
                if let Some(idx) = existing_insp_idx {
                    guard.tier_timeline.canonical_inspections[idx] = canonical_inspection;
                } else {
                    guard
                        .tier_timeline
                        .canonical_inspections
                        .push(canonical_inspection);
                }
                Ok(AdvanceTierOrReorgSuccessReturn {
                    active_tier_head: new_head,
                    rolled_back_transfer_count: 0,
                    recorded_reorg: false,
                })
            }
            AdvanceTierOrReorgPayload::SupersedePreHardReference {
                superseded_reference,
                superseded_inspection,
                replacement_head,
                replacement_inspection,
            } => {
                check_chain_and_id(
                    self.chain_identifier,
                    expected_chain_id,
                    &superseded_reference,
                )?;
                let replacement_ref = replacement_head.map(|b| *b);
                let reorg_entry = ChainSubstituteSupersededReorgEntry::try_new(
                    ChainSubstituteSupersededReorgEntryConstructorParams {
                        superseded_reference,
                        superseded_inspection,
                        replacement_reference: replacement_ref,
                    },
                )?;
                if let Some(repl) = replacement_ref {
                    if let Some(ref repl_insp) = replacement_inspection {
                        if repl_insp.read_reference() != &repl {
                            return Err(ChainSubstituteError::InspectionReferenceMismatch {
                                expected_height: repl.block_height(),
                                actual_height: repl_insp.read_reference().block_height(),
                            });
                        }
                    } else {
                        return Err(ChainSubstituteError::ReorgReplacementInvalid {
                            block_height: superseded_reference.block_height(),
                        });
                    }
                    if guard
                        .tier_timeline
                        .superseded_reorgs
                        .iter()
                        .any(|r| r.superseded_reference() == &repl)
                    {
                        return Err(ChainSubstituteError::TimelineCanonicalSupersededConflict {
                            block_height: repl.block_height(),
                        });
                    }
                }
                let existing_reorg_idx = guard
                    .tier_timeline
                    .superseded_reorgs
                    .iter()
                    .position(|r| r.superseded_reference() == &superseded_reference);
                if existing_reorg_idx.is_none() {
                    let next_len = checked_inc(
                        guard.tier_timeline.superseded_reorgs.len(),
                        ChainSubstituteTable::SupersededReorg,
                    )?;
                    check_table_cap(ChainSubstituteTable::SupersededReorg, next_len)?;
                }
                let mut proposed_heads = guard.tier_timeline.tier_heads.clone();
                if proposed_heads
                    .get(&superseded_reference.settlement_tier())
                    .is_some_and(|h| h == &superseded_reference)
                {
                    if let Some(repl) = replacement_ref {
                        proposed_heads.insert(repl.settlement_tier(), repl);
                    } else if proposed_heads.len() > 1 {
                        proposed_heads.remove(&superseded_reference.settlement_tier());
                    }
                } else if let Some(repl) = replacement_ref {
                    proposed_heads.insert(repl.settlement_tier(), repl);
                }
                validate_monotonic_tier_heads(&proposed_heads)?;

                guard.tier_timeline.tier_heads = proposed_heads;
                guard
                    .tier_timeline
                    .canonical_inspections
                    .retain(|c| c.read_reference() != &superseded_reference);
                if let (Some(repl), Some(repl_insp)) = (replacement_ref, replacement_inspection) {
                    if let Some(existing) = guard
                        .tier_timeline
                        .canonical_inspections
                        .iter_mut()
                        .find(|c| c.read_reference() == &repl)
                    {
                        *existing = *repl_insp;
                    } else {
                        let next_len = checked_inc(
                            guard.tier_timeline.canonical_inspections.len(),
                            ChainSubstituteTable::CanonicalInspection,
                        )?;
                        check_table_cap(ChainSubstituteTable::CanonicalInspection, next_len)?;
                        guard.tier_timeline.canonical_inspections.push(*repl_insp);
                    }
                }
                if let Some(idx) = existing_reorg_idx {
                    guard.tier_timeline.superseded_reorgs[idx] = reorg_entry;
                } else {
                    guard.tier_timeline.superseded_reorgs.push(reorg_entry);
                }

                let mut rolled_back = 0_usize;
                for rec in &mut guard.entitlement_lifecycles {
                    if rec.stage == ChainSubstituteTransferStage::ObservedPreHardStop
                        && rec.observed_at_reference == superseded_reference
                    {
                        rec.stage = ChainSubstituteTransferStage::RolledBackByPreHardReorg;
                        rec.hard_destruction_reference = None;
                        if let Some(backup) = rec.pre_hard_authorized_backup.clone() {
                            rec.active_evaluation = backup;
                        }
                        rolled_back =
                            checked_inc(rolled_back, ChainSubstituteTable::EntitlementLifecycle)?;
                    }
                }

                Ok(AdvanceTierOrReorgSuccessReturn {
                    active_tier_head: replacement_ref.unwrap_or(superseded_reference),
                    rolled_back_transfer_count: rolled_back,
                    recorded_reorg: true,
                })
            }
        }
    }
}
