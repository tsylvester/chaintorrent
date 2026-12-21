//! Boundary `try_new`, infallible `from_valid`, and accessors for [`ChainSubstituteSupersededReorgEntry`] and [`ChainSubstituteTierTimeline`] (`XA-06`, `EC-08`).

use std::collections::BTreeMap;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::ledger_views::{ChainIdentifier, ReferenceTierInspectionView, SettlementReference};

use super::interface::{ChainSubstituteError, ChainSubstituteTable, SettlementTierFinalitySplit};
use super::interface_state::{
    ChainSubstituteSupersededReorgEntry, ChainSubstituteSupersededReorgEntryConstructorParams,
    ChainSubstituteSupersededReorgEntryTryNewReturn, ChainSubstituteTierTimeline,
    ChainSubstituteTierTimelineConstructorParams, ChainSubstituteTierTimelineTryNewReturn,
    ValidChainSubstituteTierTimelineParams,
};
use super::state::{check_chain_and_id, check_table_cap, validate_monotonic_tier_heads};

impl ChainSubstituteSupersededReorgEntry {
    /// Validates pre-`Hard` reorganizable tier, inspection alignment, and distinct same-chain replacement (`XA-06`, `EC-08`).
    pub fn try_new(
        params: ChainSubstituteSupersededReorgEntryConstructorParams,
    ) -> ChainSubstituteSupersededReorgEntryTryNewReturn {
        match SettlementTierFinalitySplit::from_settlement_tier(
            params.superseded_reference.settlement_tier(),
        ) {
            SettlementTierFinalitySplit::PreHard(_) => {}
            SettlementTierFinalitySplit::Finalized(finalized_tier) => {
                return Err(ChainSubstituteError::FinalizedReferenceReorgForbidden {
                    finalized_tier,
                    block_height: params.superseded_reference.block_height(),
                });
            }
        }
        if params.superseded_inspection.read_reference() != &params.superseded_reference {
            return Err(ChainSubstituteError::InspectionReferenceMismatch {
                expected_height: params.superseded_reference.block_height(),
                actual_height: params.superseded_inspection.read_reference().block_height(),
            });
        }
        if let Some(replacement) = params.replacement_reference {
            check_chain_and_id(
                params.superseded_reference.chain_identifier(),
                params.superseded_reference.chain_id_number(),
                &replacement,
            )?;
            if replacement == params.superseded_reference {
                return Err(ChainSubstituteError::ReorgReplacementInvalid {
                    block_height: params.superseded_reference.block_height(),
                });
            }
        }
        Ok(Self {
            superseded_reference: params.superseded_reference,
            superseded_inspection: params.superseded_inspection,
            replacement_reference: params.replacement_reference,
        })
    }

    /// Borrows `superseded_reference`.
    #[must_use]
    pub const fn superseded_reference(&self) -> &SettlementReference {
        &self.superseded_reference
    }
    /// Borrows `superseded_inspection`.
    #[must_use]
    pub const fn superseded_inspection(&self) -> &ReferenceTierInspectionView {
        &self.superseded_inspection
    }
    /// Borrows `replacement_reference`.
    #[must_use]
    pub const fn replacement_reference(&self) -> Option<&SettlementReference> {
        self.replacement_reference.as_ref()
    }
    /// Returns owning `ChainIdentifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.superseded_reference.chain_identifier()
    }
}

impl ChainSubstituteTierTimeline {
    /// Validates non-empty monotonic tier heads, uniform chain/ID, disjoint canonical vs superseded state, and capacity ceilings.
    pub fn try_new(
        params: ChainSubstituteTierTimelineConstructorParams,
    ) -> ChainSubstituteTierTimelineTryNewReturn {
        if params.tier_heads.is_empty() {
            return Err(ChainSubstituteError::NonMonotonicTierTimeline {
                lower_tier: SettlementTierIdentifier::Settled,
                higher_tier: SettlementTierIdentifier::Included,
            });
        }
        check_table_cap(ChainSubstituteTable::TierHead, params.tier_heads.len())?;
        check_table_cap(
            ChainSubstituteTable::CanonicalInspection,
            params.canonical_inspections.len(),
        )?;
        check_table_cap(
            ChainSubstituteTable::SupersededReorg,
            params.superseded_reorgs.len(),
        )?;

        for (&tier_key, head) in &params.tier_heads {
            check_chain_and_id(params.chain_identifier, params.chain_id_number, head)?;
            if head.settlement_tier() != tier_key {
                return Err(ChainSubstituteError::NonMonotonicTierTimeline {
                    lower_tier: head.settlement_tier(),
                    higher_tier: tier_key,
                });
            }
        }
        validate_monotonic_tier_heads(&params.tier_heads)?;

        for (i, insp) in params.canonical_inspections.iter().enumerate() {
            check_chain_and_id(
                params.chain_identifier,
                params.chain_id_number,
                insp.read_reference(),
            )?;
            for other in params
                .canonical_inspections
                .iter()
                .skip(i.saturating_add(1))
            {
                if insp.read_reference() == other.read_reference() {
                    return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                        table: ChainSubstituteTable::CanonicalInspection,
                    });
                }
            }
        }

        for (i, reorg) in params.superseded_reorgs.iter().enumerate() {
            check_chain_and_id(
                params.chain_identifier,
                params.chain_id_number,
                reorg.superseded_reference(),
            )?;
            for other in params.superseded_reorgs.iter().skip(i.saturating_add(1)) {
                if reorg.superseded_reference() == other.superseded_reference() {
                    return Err(ChainSubstituteError::DuplicateLedgerEntryKey {
                        table: ChainSubstituteTable::SupersededReorg,
                    });
                }
            }
            if params
                .tier_heads
                .values()
                .any(|h| h == reorg.superseded_reference())
                || params
                    .canonical_inspections
                    .iter()
                    .any(|c| c.read_reference() == reorg.superseded_reference())
            {
                return Err(ChainSubstituteError::TimelineCanonicalSupersededConflict {
                    block_height: reorg.superseded_reference().block_height(),
                });
            }
        }

        Ok(Self {
            chain_identifier: params.chain_identifier,
            chain_id_number: params.chain_id_number,
            tier_heads: params.tier_heads,
            canonical_inspections: params.canonical_inspections,
            superseded_reorgs: params.superseded_reorgs,
        })
    }

    /// Infallibly seeds a one-head timeline from [`super::VerifiedChainDeclarationAndHead`] with zero runtime checks.
    #[must_use]
    pub fn from_valid(params: ValidChainSubstituteTierTimelineParams) -> Self {
        let head = params.verified_head.canonical_head;
        let chain_identifier = head.chain_identifier();
        let chain_id_number = head.chain_id_number();
        let mut tier_heads = BTreeMap::new();
        tier_heads.insert(head.settlement_tier(), head);
        Self {
            chain_identifier,
            chain_id_number,
            tier_heads,
            canonical_inspections: vec![params.verified_head.canonical_inspection],
            superseded_reorgs: Vec::new(),
        }
    }

    /// Returns `chain_identifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }
    /// Returns `chain_id_number`.
    #[must_use]
    pub const fn chain_id_number(&self) -> u64 {
        self.chain_id_number
    }
    /// Borrows `tier_heads`.
    #[must_use]
    pub const fn tier_heads(&self) -> &BTreeMap<SettlementTierIdentifier, SettlementReference> {
        &self.tier_heads
    }
    /// Borrows `canonical_inspections`.
    #[must_use]
    pub fn canonical_inspections(&self) -> &[ReferenceTierInspectionView] {
        &self.canonical_inspections
    }
    /// Borrows `superseded_reorgs`.
    #[must_use]
    pub fn superseded_reorgs(&self) -> &[ChainSubstituteSupersededReorgEntry] {
        &self.superseded_reorgs
    }
    /// Returns the highest-tier canonical head in `tier_heads`.
    #[must_use]
    pub fn highest_canonical_head(&self) -> Option<SettlementReference> {
        let order = [
            SettlementTierIdentifier::Settled,
            SettlementTierIdentifier::Hard,
            SettlementTierIdentifier::Soft,
            SettlementTierIdentifier::Included,
        ];
        for tier in order {
            if let Some(&head) = self.tier_heads.get(&tier) {
                return Some(head);
            }
        }
        None
    }
}
