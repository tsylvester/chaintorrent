//! Boundary constructor and accessors for `AssetLedgerStateView` (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-07`–`LC-09`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S23`, `S43`, `X33`).

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::{
    ContentTermsProduct, ContentTermsProductReceiptParams, DeploymentId, DeploymentIdReceiptParams,
    PrincipalId,
};
use protocol_products::key_commitment::{PqKeyCommitment, PqKeyCommitmentReceiptParams};
use protocol_products::merkle_commitment::{MerkleRoot, PlaintextRootDisclosureMode};

use super::interface::{
    BFreezeContinuityPosture, BaseCatalogPricingPolicy, ChainIdentifier, MAX_ASSET_ALIAS_BINDINGS,
    MAX_ASSET_DEPLOYMENTS, MAX_ASSET_PARAMETER_SETS, ParameterSetLifecycleState,
};
use super::interface_assets::{
    AliasBindingRecordView, AssetLedgerStateView, AssetLedgerStateViewConstructorParams,
    AssetLedgerStateViewTryNewReturn, AssetParameterSetRecordView, EntitlementSupplyStateView,
    EscrowAndClaimStateView,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::validate_principal_for_chain;

impl AssetLedgerStateView {
    /// Validates `Asset` principals, `ML-DSA-87` `PqKeyCommitment` anchor, `LI-01` content terms, `Base`/escrow pricing policy, parameter sets, deployments, checked supply parity, and strictly ascending append-only aliases (`LC-01`, `LC-03`, `LC-07`–`LC-09`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S23`, `S43`, `X33`).
    pub fn try_new(
        params: AssetLedgerStateViewConstructorParams,
    ) -> AssetLedgerStateViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        validate_principal_for_chain(chain, &params.authority_principal)?;
        validate_principal_for_chain(chain, &params.entitlement_contract)?;
        validate_principal_for_chain(chain, &params.issuance_authority)?;
        if let Some(claimed_principal) = params.escrow_and_claim.claimed_authority_principal() {
            validate_principal_for_chain(chain, claimed_principal)?;
        }
        let _ = params
            .authority_pq_commitment
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: params.authority_pq_commitment.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;
        let _ = params
            .content_terms
            .decode_receipt(ContentTermsProductReceiptParams {
                accepted_form: params.content_terms.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;

        let is_priced = params.supply_state.unit_price_atomic() > 0;
        if params.escrow_and_claim.authority_posture()
            == DeploymentAuthorityPosture::FirstFinderEscrow
            && is_priced
        {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }
        let expects_base_policy = match chain {
            ChainIdentifier::Base => true,
            ChainIdentifier::ChainPq => false,
        };
        if expects_base_policy != params.base_pricing_policy.is_some() {
            return Err(ChainLedgerViewError::BasePricingPolicyPresenceMismatch { chain });
        }
        if !chain.admits_base_catalog_pricing(
            params.base_pricing_policy,
            is_priced,
            PlaintextRootDisclosureMode::Public,
        ) {
            return Err(ChainLedgerViewError::BaseCatalogPricingPolicyViolation {
                is_priced,
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            });
        }

        if params.parameter_sets.is_empty()
            || params.parameter_sets.len() > MAX_ASSET_PARAMETER_SETS
        {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_ASSET_PARAMETER_SETS,
                actual_items: params.parameter_sets.len(),
            });
        }
        let mut live_sum = 0_u64;
        let mut has_live_set = false;
        for (idx, pset) in params.parameter_sets.iter().enumerate() {
            if pset.asset_root() != &params.asset_root {
                return Err(ChainLedgerViewError::RecordFieldMismatch);
            }
            let capability = pset.credential_form().capability_choice();
            if !chain.admits_capability_choice(capability) {
                return Err(
                    ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                        capability,
                    },
                );
            }
            if params.parameter_sets[..idx]
                .iter()
                .any(|prev| prev.parameter_set_digest() == pset.parameter_set_digest())
            {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
            if pset.lifecycle_state() == ParameterSetLifecycleState::Live {
                has_live_set = true;
            }
            live_sum = live_sum
                .checked_add(pset.live_entitlement_count())
                .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        }

        if params.deployment_ids.len() > MAX_ASSET_DEPLOYMENTS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_ASSET_DEPLOYMENTS,
                actual_items: params.deployment_ids.len(),
            });
        }
        if !params.deployment_ids.is_empty() && !has_live_set {
            return Err(ChainLedgerViewError::NoLiveParameterSetForDeployedAsset);
        }
        for (idx, dep_id) in params.deployment_ids.iter().enumerate() {
            let _ = dep_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                })
                .map_err(ChainLedgerViewError::DeploymentIdentity)?;
            if params.deployment_ids[..idx].contains(dep_id) {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
        }

        if live_sum != params.supply_state.active_live_count() {
            return Err(ChainLedgerViewError::SupplyCountInconsistent);
        }

        if params.alias_bindings.len() > MAX_ASSET_ALIAS_BINDINGS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_ASSET_ALIAS_BINDINGS,
                actual_items: params.alias_bindings.len(),
            });
        }
        for (idx, alias) in params.alias_bindings.iter().enumerate() {
            if alias.bound_asset_root() != &params.asset_root {
                return Err(ChainLedgerViewError::RecordFieldMismatch);
            }
            if let Some(prev_idx) = idx.checked_sub(1)
                && alias.append_sequence() <= params.alias_bindings[prev_idx].append_sequence()
            {
                return Err(ChainLedgerViewError::NonAscendingSequenceOrder);
            }
        }

        Ok(Self {
            settlement_reference: params.settlement_reference,
            asset_root: params.asset_root,
            authority_principal: params.authority_principal,
            authority_pq_commitment: params.authority_pq_commitment,
            entitlement_contract: params.entitlement_contract,
            issuance_authority: params.issuance_authority,
            content_terms: params.content_terms,
            base_pricing_policy: params.base_pricing_policy,
            b_freeze_continuity: params.b_freeze_continuity,
            escrow_and_claim: params.escrow_and_claim,
            supply_state: params.supply_state,
            parameter_sets: params.parameter_sets,
            deployment_ids: params.deployment_ids,
            alias_bindings: params.alias_bindings,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `asset_root`.
    #[must_use]
    pub const fn asset_root(&self) -> &MerkleRoot {
        &self.asset_root
    }
    /// Borrows `authority_principal`.
    #[must_use]
    pub const fn authority_principal(&self) -> &PrincipalId {
        &self.authority_principal
    }
    /// Borrows `authority_pq_commitment`.
    #[must_use]
    pub const fn authority_pq_commitment(&self) -> &PqKeyCommitment {
        &self.authority_pq_commitment
    }
    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }
    /// Borrows `issuance_authority`.
    #[must_use]
    pub const fn issuance_authority(&self) -> &PrincipalId {
        &self.issuance_authority
    }
    /// Borrows `content_terms`.
    #[must_use]
    pub const fn content_terms(&self) -> &ContentTermsProduct {
        &self.content_terms
    }
    /// Returns `base_pricing_policy`.
    #[must_use]
    pub const fn base_pricing_policy(&self) -> Option<BaseCatalogPricingPolicy> {
        self.base_pricing_policy
    }
    /// Returns `b_freeze_continuity`.
    #[must_use]
    pub const fn b_freeze_continuity(&self) -> BFreezeContinuityPosture {
        self.b_freeze_continuity
    }
    /// Borrows `escrow_and_claim`.
    #[must_use]
    pub const fn escrow_and_claim(&self) -> &EscrowAndClaimStateView {
        &self.escrow_and_claim
    }
    /// Borrows `supply_state`.
    #[must_use]
    pub const fn supply_state(&self) -> &EntitlementSupplyStateView {
        &self.supply_state
    }
    /// Borrows `parameter_sets`.
    #[must_use]
    pub fn parameter_sets(&self) -> &[AssetParameterSetRecordView] {
        &self.parameter_sets
    }
    /// Borrows `deployment_ids`.
    #[must_use]
    pub fn deployment_ids(&self) -> &[DeploymentId] {
        &self.deployment_ids
    }
    /// Borrows `alias_bindings`.
    #[must_use]
    pub fn alias_bindings(&self) -> &[AliasBindingRecordView] {
        &self.alias_bindings
    }
}
