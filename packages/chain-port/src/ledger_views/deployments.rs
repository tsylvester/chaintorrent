//! Boundary constructor and accessors for state-locked `DeploymentLedgerRecordView` (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-04`, `LC-09`, `R11`, `BS20`, `BS29`, `S23`).

use protocol_products::compatibility_suite::{
    AdvisoryBacklinkPresence, CompatibilityStatementProduct, CompatibilityStatementReceiptParams,
    DeploymentAuthorityPosture, DeploymentHashCardProduct, DeploymentHashCardReceiptParams,
    HashCardAdvisoryBacklinkView, PayloadCipherIv,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams, ContentTermsProduct,
    ContentTermsProductReceiptParams, DeploymentId, DeploymentIdReceiptParams,
    SettlementTierIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, PlaintextRootCommitment, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{DecodePieceGeometryReceiptParams, PieceGeometryProduct};

use super::interface::{BaseCatalogPricingPolicy, ChainIdentifier};
use super::interface_deployments_and_assets::{
    DeploymentLedgerRecordView, DeploymentLedgerRecordViewConstructorParams,
    DeploymentLedgerRecordViewTryNewReturn, DeploymentLocatorsView,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::validate_freshness_window;

impl DeploymentLedgerRecordView {
    /// Validates all embedded deployment boundary products, chain suite/capability policy, `$0.00` `Base`/escrow policy, settlement tier, Option C1 plaintext root, advisory backlink, and live-set sidecar coverage (`FF-04`, `LI-01`, `LC-01`, `LC-03`, `LC-04`, `LC-09`, `R11`, `BS20`, `BS29`, `S23`).
    pub fn try_new(
        params: DeploymentLedgerRecordViewConstructorParams,
    ) -> DeploymentLedgerRecordViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        let _ = params
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: params.deployment_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let _ = params
            .compatibility_suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: params.compatibility_suite_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let stmt_view = params
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: params.compatibility_statement.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::CompatibilitySuite)?;
        let _ = params
            .piece_geometry
            .decode_receipt(DecodePieceGeometryReceiptParams {
                accepted_form: params.piece_geometry.form(),
            })
            .map_err(ChainLedgerViewError::PieceGeometry)?;
        let _ = params
            .content_terms
            .decode_receipt(ContentTermsProductReceiptParams {
                accepted_form: params.content_terms.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let hc_view = params
            .hash_card
            .decode_receipt(DeploymentHashCardReceiptParams {
                accepted_form: params.hash_card.form_descriptor(),
                admitted_release_set: None,
            })
            .map_err(ChainLedgerViewError::CompatibilitySuite)?;

        let capability = stmt_view.common().capability_choice;
        if !chain.admits_capability_choice(capability) {
            return Err(
                ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq { capability },
            );
        }
        if stmt_view.common().chain_forms != chain.suite_chain_forms() {
            let actual = match stmt_view.common().chain_forms {
                protocol_products::compatibility_suite::SuiteChainFormsIdentifier::Evm => {
                    ChainIdentifier::Base
                }
                protocol_products::compatibility_suite::SuiteChainFormsIdentifier::ChainPq => {
                    ChainIdentifier::ChainPq
                }
            };
            return Err(ChainLedgerViewError::ChainIdentifierMismatch {
                expected: chain,
                actual,
            });
        }
        if stmt_view.suite_id() != &params.compatibility_suite_id {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if stmt_view.common().commitment_scheme != params.commitment_scheme_id {
            return Err(ChainLedgerViewError::CommitmentSchemeMismatch {
                expected: params.commitment_scheme_id,
                actual: stmt_view.common().commitment_scheme,
            });
        }
        if params.ciphertext_root.scheme_id() != params.commitment_scheme_id {
            return Err(ChainLedgerViewError::CommitmentSchemeMismatch {
                expected: params.commitment_scheme_id,
                actual: params.ciphertext_root.scheme_id(),
            });
        }
        if params.payload_cipher_iv.counter_layout()
            != params.piece_geometry.form().counter_layout()
        {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if params.authority_posture == DeploymentAuthorityPosture::FirstFinderEscrow
            && params.is_priced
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
        let disclosure_mode = params.plaintext_root_commitment.disclosure_mode();
        if !chain.admits_base_catalog_pricing(
            params.base_pricing_policy,
            params.is_priced,
            disclosure_mode,
        ) {
            return Err(ChainLedgerViewError::BaseCatalogPricingPolicyViolation {
                is_priced: params.is_priced,
                disclosure_mode,
            });
        }
        let _ = params
            .min_settlement_tier
            .validate_for_deployment_pricing(params.is_priced)
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        validate_freshness_window(params.tau_soft_seconds)?;
        validate_freshness_window(params.tau_wallet_seconds)?;

        match disclosure_mode {
            PlaintextRootDisclosureMode::Public => {
                if params.asset_root.scheme_id() != CommitmentSchemeId::CtMerkle512_4kV1
                    || params.plaintext_root_commitment.root() != Some(params.asset_root)
                {
                    return Err(ChainLedgerViewError::PlaintextRootDisclosureMismatch);
                }
            }
            PlaintextRootDisclosureMode::Keyed => {
                if params
                    .plaintext_root_commitment
                    .root()
                    .map(|r| r.scheme_id())
                    != Some(params.commitment_scheme_id)
                {
                    return Err(ChainLedgerViewError::PlaintextRootDisclosureMismatch);
                }
            }
            PlaintextRootDisclosureMode::Absent => {
                if params.plaintext_root_commitment.root().is_some() {
                    return Err(ChainLedgerViewError::PlaintextRootDisclosureMismatch);
                }
            }
        }

        match (
            params.advisory_presence,
            params.advisory_root,
            hc_view.advisory_backlink,
        ) {
            (
                AdvisoryBacklinkPresence::Unanchored,
                None,
                HashCardAdvisoryBacklinkView::Unanchored,
            ) => {}
            (
                AdvisoryBacklinkPresence::Anchored,
                Some(root),
                HashCardAdvisoryBacklinkView::Anchored { advisory_root },
            ) => {
                if root.to_bytes() != advisory_root {
                    return Err(ChainLedgerViewError::AdvisoryPresenceMismatch);
                }
            }
            (
                AdvisoryBacklinkPresence::Unanchored,
                Some(_),
                HashCardAdvisoryBacklinkView::Unanchored
                | HashCardAdvisoryBacklinkView::Anchored { .. },
            )
            | (
                AdvisoryBacklinkPresence::Unanchored,
                None,
                HashCardAdvisoryBacklinkView::Anchored { .. },
            )
            | (
                AdvisoryBacklinkPresence::Anchored,
                None,
                HashCardAdvisoryBacklinkView::Unanchored
                | HashCardAdvisoryBacklinkView::Anchored { .. },
            )
            | (
                AdvisoryBacklinkPresence::Anchored,
                Some(_),
                HashCardAdvisoryBacklinkView::Unanchored,
            ) => {
                return Err(ChainLedgerViewError::AdvisoryPresenceMismatch);
            }
        }

        if hc_view.authority_posture != params.authority_posture
            || hc_view.deployment_id != params.deployment_id
            || hc_view.compatibility_statement != params.compatibility_statement
            || hc_view.initialization_vector != params.payload_cipher_iv
            || hc_view.piece_geometry != params.piece_geometry
            || hc_view.deployment_commitment_scheme != params.commitment_scheme_id
            || hc_view.ciphertext_root != params.ciphertext_root
            || hc_view.plaintext_commitment != params.plaintext_root_commitment
            || hc_view.tau_soft_seconds != params.tau_soft_seconds
            || hc_view.tau_wallet_seconds != params.tau_wallet_seconds
            || hc_view.is_priced != params.is_priced
            || hc_view.min_settlement_tier != params.min_settlement_tier
            || hc_view.content_terms != params.content_terms
        {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if params.locators_view.settlement_reference() != &params.settlement_reference
            || params.locators_view.asset_root() != &params.asset_root
            || params.locators_view.deployment_id() != &params.deployment_id
            || params.locators_view.commitment_scheme_id() != params.commitment_scheme_id
            || params.locators_view.ciphertext_root() != &params.ciphertext_root
        {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if params.locators_view.sidecar_locators().len() != hc_view.live_sidecars.len() {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        for hc_sc in &hc_view.live_sidecars {
            let covered = params.locators_view.sidecar_locators().iter().any(|entry| {
                entry.parameter_set_digest() == &hc_sc.parameter_set_digest
                    && entry.sidecar_root() == &hc_sc.sidecar_root
            });
            if !covered {
                return Err(ChainLedgerViewError::RecordFieldMismatch);
            }
        }

        Ok(Self {
            settlement_reference: params.settlement_reference,
            asset_root: params.asset_root,
            deployment_id: params.deployment_id,
            compatibility_suite_id: params.compatibility_suite_id,
            compatibility_statement: params.compatibility_statement,
            hash_card: params.hash_card,
            authority_posture: params.authority_posture,
            piece_geometry: params.piece_geometry,
            payload_cipher_iv: params.payload_cipher_iv,
            commitment_scheme_id: params.commitment_scheme_id,
            ciphertext_root: params.ciphertext_root,
            plaintext_root_commitment: params.plaintext_root_commitment,
            content_terms: params.content_terms,
            is_priced: params.is_priced,
            base_pricing_policy: params.base_pricing_policy,
            min_settlement_tier: params.min_settlement_tier,
            tau_soft_seconds: params.tau_soft_seconds,
            tau_wallet_seconds: params.tau_wallet_seconds,
            locators_view: params.locators_view,
            advisory_presence: params.advisory_presence,
            advisory_root: params.advisory_root,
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
    /// Borrows `deployment_id`.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }
    /// Borrows `compatibility_suite_id`.
    #[must_use]
    pub const fn compatibility_suite_id(&self) -> &CompatibilitySuiteId {
        &self.compatibility_suite_id
    }
    /// Borrows `compatibility_statement`.
    #[must_use]
    pub const fn compatibility_statement(&self) -> &CompatibilityStatementProduct {
        &self.compatibility_statement
    }
    /// Borrows `hash_card`.
    #[must_use]
    pub const fn hash_card(&self) -> &DeploymentHashCardProduct {
        &self.hash_card
    }
    /// Returns `authority_posture`.
    #[must_use]
    pub const fn authority_posture(&self) -> DeploymentAuthorityPosture {
        self.authority_posture
    }
    /// Borrows `piece_geometry`.
    #[must_use]
    pub const fn piece_geometry(&self) -> &PieceGeometryProduct {
        &self.piece_geometry
    }
    /// Returns `payload_cipher_iv`.
    #[must_use]
    pub const fn payload_cipher_iv(&self) -> PayloadCipherIv {
        self.payload_cipher_iv
    }
    /// Returns `commitment_scheme_id`.
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }
    /// Borrows `ciphertext_root`.
    #[must_use]
    pub const fn ciphertext_root(&self) -> &MerkleRoot {
        &self.ciphertext_root
    }
    /// Returns `plaintext_root_commitment`.
    #[must_use]
    pub const fn plaintext_root_commitment(&self) -> PlaintextRootCommitment {
        self.plaintext_root_commitment
    }
    /// Borrows `content_terms`.
    #[must_use]
    pub const fn content_terms(&self) -> &ContentTermsProduct {
        &self.content_terms
    }
    /// Returns `is_priced`.
    #[must_use]
    pub const fn is_priced(&self) -> bool {
        self.is_priced
    }
    /// Returns `base_pricing_policy`.
    #[must_use]
    pub const fn base_pricing_policy(&self) -> Option<BaseCatalogPricingPolicy> {
        self.base_pricing_policy
    }
    /// Returns `min_settlement_tier`.
    #[must_use]
    pub const fn min_settlement_tier(&self) -> SettlementTierIdentifier {
        self.min_settlement_tier
    }
    /// Returns `tau_soft_seconds`.
    #[must_use]
    pub const fn tau_soft_seconds(&self) -> u32 {
        self.tau_soft_seconds
    }
    /// Returns `tau_wallet_seconds`.
    #[must_use]
    pub const fn tau_wallet_seconds(&self) -> u32 {
        self.tau_wallet_seconds
    }
    /// Borrows `locators_view`.
    #[must_use]
    pub const fn locators_view(&self) -> &DeploymentLocatorsView {
        &self.locators_view
    }
    /// Returns `advisory_presence`.
    #[must_use]
    pub const fn advisory_presence(&self) -> AdvisoryBacklinkPresence {
        self.advisory_presence
    }
    /// Returns `advisory_root`.
    #[must_use]
    pub const fn advisory_root(&self) -> Option<MerkleRoot> {
        self.advisory_root
    }
}
