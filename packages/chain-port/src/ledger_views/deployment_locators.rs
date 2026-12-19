//! Boundary constructors and accessors for magnet-sufficient `DeploymentSidecarLocatorEntry` and `DeploymentLocatorsView` (`FF-04`, `LC-09`, `R11`, `BS20`, `BX09`, `BX12`).

use protocol_products::compatibility_suite::{
    MAX_HASH_CARD_LIVE_PARAMETER_SETS, MAX_LOCATORS_PER_SWARM_OBJECT,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, ParameterSetDigest, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorProduct, SwarmLocatorTargetView,
};

use super::interface_deployments_and_assets::{
    DeploymentLocatorsView, DeploymentLocatorsViewConstructorParams,
    DeploymentLocatorsViewTryNewReturn, DeploymentSidecarLocatorEntry,
    DeploymentSidecarLocatorEntryConstructorParams, DeploymentSidecarLocatorEntryTryNewReturn,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;

impl DeploymentSidecarLocatorEntry {
    /// Validates `1..=MAX_LOCATORS_PER_SWARM_OBJECT` magnet-sufficient sidecar locators bound to `(deployment_id, parameter_set_digest, sidecar_root)` (`FF-04`, `LC-09`, `R11`, `BS20`, `BX09`, `BX12`).
    pub fn try_new(
        params: DeploymentSidecarLocatorEntryConstructorParams,
    ) -> DeploymentSidecarLocatorEntryTryNewReturn {
        let _ = params
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: params.deployment_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let _ = params
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: params.parameter_set_digest.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if params.locators.is_empty() || params.locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_LOCATORS_PER_SWARM_OBJECT,
                actual_items: params.locators.len(),
            });
        }
        for (idx, locator) in params.locators.iter().enumerate() {
            if params.locators[..idx].contains(locator) {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
            let decoded = locator
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: locator.form(),
                })
                .map_err(ChainLedgerViewError::SwarmLocators)?;
            match decoded.view.target {
                SwarmLocatorTargetView::DeploymentSidecar {
                    deployment_id,
                    parameter_set_digest,
                    object_root,
                } => {
                    if deployment_id != params.deployment_id
                        || parameter_set_digest != params.parameter_set_digest
                        || object_root != params.sidecar_root
                    {
                        return Err(ChainLedgerViewError::LocatorBindingMismatch);
                    }
                }
                SwarmLocatorTargetView::RootOnly { .. }
                | SwarmLocatorTargetView::DeploymentCiphertext { .. } => {
                    return Err(ChainLedgerViewError::LocatorBindingMismatch);
                }
            }
        }
        Ok(Self {
            deployment_id: params.deployment_id,
            parameter_set_digest: params.parameter_set_digest,
            sidecar_root: params.sidecar_root,
            locators: params.locators,
        })
    }

    /// Borrows `deployment_id`.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Borrows `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }

    /// Borrows `sidecar_root`.
    #[must_use]
    pub const fn sidecar_root(&self) -> &MerkleRoot {
        &self.sidecar_root
    }

    /// Borrows `locators`.
    #[must_use]
    pub fn locators(&self) -> &[SwarmLocatorProduct] {
        &self.locators
    }
}

impl DeploymentLocatorsView {
    /// Validates magnet-sufficient ciphertext and per-live-parameter-set sidecar locator lists (`FF-04`, `LC-09`, `BS20`, `BX09`, `BX12`).
    pub fn try_new(
        params: DeploymentLocatorsViewConstructorParams,
    ) -> DeploymentLocatorsViewTryNewReturn {
        let _ = params
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: params.deployment_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if params.ciphertext_root.scheme_id() != params.commitment_scheme_id {
            return Err(ChainLedgerViewError::CommitmentSchemeMismatch {
                expected: params.commitment_scheme_id,
                actual: params.ciphertext_root.scheme_id(),
            });
        }
        if params.ciphertext_locators.is_empty()
            || params.ciphertext_locators.len() > MAX_LOCATORS_PER_SWARM_OBJECT
        {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_LOCATORS_PER_SWARM_OBJECT,
                actual_items: params.ciphertext_locators.len(),
            });
        }
        for (idx, locator) in params.ciphertext_locators.iter().enumerate() {
            if params.ciphertext_locators[..idx].contains(locator) {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
            let decoded = locator
                .decode_receipt(DecodeSwarmLocatorParams {
                    accepted_form: locator.form(),
                })
                .map_err(ChainLedgerViewError::SwarmLocators)?;
            match decoded.view.target {
                SwarmLocatorTargetView::DeploymentCiphertext {
                    deployment_id,
                    object_root,
                } => {
                    if deployment_id != params.deployment_id
                        || object_root != params.ciphertext_root
                    {
                        return Err(ChainLedgerViewError::LocatorBindingMismatch);
                    }
                }
                SwarmLocatorTargetView::RootOnly { .. }
                | SwarmLocatorTargetView::DeploymentSidecar { .. } => {
                    return Err(ChainLedgerViewError::LocatorBindingMismatch);
                }
            }
        }
        if params.sidecar_locators.is_empty()
            || params.sidecar_locators.len() > MAX_HASH_CARD_LIVE_PARAMETER_SETS
        {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
                actual_items: params.sidecar_locators.len(),
            });
        }
        for (idx, entry) in params.sidecar_locators.iter().enumerate() {
            if entry.deployment_id() != &params.deployment_id {
                return Err(ChainLedgerViewError::LocatorBindingMismatch);
            }
            if entry.sidecar_root().scheme_id() != params.commitment_scheme_id {
                return Err(ChainLedgerViewError::CommitmentSchemeMismatch {
                    expected: params.commitment_scheme_id,
                    actual: entry.sidecar_root().scheme_id(),
                });
            }
            if params.sidecar_locators[..idx]
                .iter()
                .any(|prev| prev.parameter_set_digest() == entry.parameter_set_digest())
            {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            asset_root: params.asset_root,
            deployment_id: params.deployment_id,
            commitment_scheme_id: params.commitment_scheme_id,
            ciphertext_root: params.ciphertext_root,
            ciphertext_locators: params.ciphertext_locators,
            sidecar_locators: params.sidecar_locators,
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

    /// Borrows `ciphertext_locators`.
    #[must_use]
    pub fn ciphertext_locators(&self) -> &[SwarmLocatorProduct] {
        &self.ciphertext_locators
    }

    /// Borrows `sidecar_locators`.
    #[must_use]
    pub fn sidecar_locators(&self) -> &[DeploymentSidecarLocatorEntry] {
        &self.sidecar_locators
    }
}
