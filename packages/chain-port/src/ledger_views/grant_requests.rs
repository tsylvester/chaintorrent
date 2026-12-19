//! Boundary constructors and accessors for durable zero-authority `GrantRequestRecordView` and paginated `GrantRequestBatchPageView` (`LC-06`, `LC-12`).

use protocol_products::deployment_identity::{
    EntitlementId, PrincipalId, PrincipalIdReceiptParams,
};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{GrantRequestStatus, MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS};
use super::interface_entitlements_and_accounts::{
    GrantRequestBatchPageView, GrantRequestBatchPageViewConstructorParams,
    GrantRequestBatchPageViewTryNewReturn, GrantRequestRecordView,
    GrantRequestRecordViewConstructorParams, GrantRequestRecordViewTryNewReturn,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::{
    chain_from_principal_form, validate_entitlement_for_chain, validate_pagination_bounds,
    validate_principal_for_chain,
};

impl GrantRequestRecordView {
    /// Validates zero decryption authority (`confers_decryption_authority == false`), non-zero open timestamp, and status-consistent close/entitlement fields (`LC-12`).
    pub fn try_new(
        params: GrantRequestRecordViewConstructorParams,
    ) -> GrantRequestRecordViewTryNewReturn {
        if params.confers_decryption_authority {
            return Err(ChainLedgerViewError::OpenGrantRequestCannotAuthorize);
        }
        if params.opened_at_unix_seconds == 0 {
            return Err(ChainLedgerViewError::ZeroTimestamp);
        }
        let _ = params
            .requester_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.requester_principal.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let chain = chain_from_principal_form(params.requester_principal.form_descriptor());
        match (
            params.status,
            params.closed_at_unix_seconds,
            params.fulfilling_entitlement_id.as_ref(),
        ) {
            (GrantRequestStatus::OpenZeroAuthority, None, None) => {}
            (GrantRequestStatus::FulfilledBySettledGrant, Some(closed_ts), Some(ent_id))
                if closed_ts >= params.opened_at_unix_seconds =>
            {
                validate_entitlement_for_chain(chain, ent_id)?;
            }
            (GrantRequestStatus::WithdrawnByRequester, Some(closed_ts), None)
                if closed_ts >= params.opened_at_unix_seconds => {}
            (GrantRequestStatus::OpenZeroAuthority, _, _)
            | (GrantRequestStatus::FulfilledBySettledGrant, _, _)
            | (GrantRequestStatus::WithdrawnByRequester, _, _) => {
                return Err(ChainLedgerViewError::InvalidGrantRequestState);
            }
        }
        Ok(Self {
            requester_principal: params.requester_principal,
            asset_root: params.asset_root,
            status: params.status,
            opened_at_unix_seconds: params.opened_at_unix_seconds,
            closed_at_unix_seconds: params.closed_at_unix_seconds,
            fulfilling_entitlement_id: params.fulfilling_entitlement_id,
            confers_decryption_authority: params.confers_decryption_authority,
        })
    }

    /// Borrows `requester_principal`.
    #[must_use]
    pub const fn requester_principal(&self) -> &PrincipalId {
        &self.requester_principal
    }
    /// Borrows `asset_root`.
    #[must_use]
    pub const fn asset_root(&self) -> &MerkleRoot {
        &self.asset_root
    }
    /// Returns `status`.
    #[must_use]
    pub const fn status(&self) -> GrantRequestStatus {
        self.status
    }
    /// Returns `opened_at_unix_seconds`.
    #[must_use]
    pub const fn opened_at_unix_seconds(&self) -> u64 {
        self.opened_at_unix_seconds
    }
    /// Returns `closed_at_unix_seconds`.
    #[must_use]
    pub const fn closed_at_unix_seconds(&self) -> Option<u64> {
        self.closed_at_unix_seconds
    }
    /// Borrows `fulfilling_entitlement_id`.
    #[must_use]
    pub const fn fulfilling_entitlement_id(&self) -> Option<&EntitlementId> {
        self.fulfilling_entitlement_id.as_ref()
    }
    /// Returns `confers_decryption_authority`.
    #[must_use]
    pub const fn confers_decryption_authority(&self) -> bool {
        self.confers_decryption_authority
    }
}

impl GrantRequestBatchPageView {
    /// Validates `0..=256` page items, chain principal parity, distinct `(requester_principal, asset_root)` keys, checked pagination offsets, and `Chain_PQ`-only `state_proof` rules (`LC-06`, `LC-12`).
    pub fn try_new(
        params: GrantRequestBatchPageViewConstructorParams,
    ) -> GrantRequestBatchPageViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        if params.requests.len() > MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS,
                actual_items: params.requests.len(),
            });
        }
        for (idx, req) in params.requests.iter().enumerate() {
            validate_principal_for_chain(chain, req.requester_principal())?;
            if let Some(ent_id) = req.fulfilling_entitlement_id() {
                validate_entitlement_for_chain(chain, ent_id)?;
            }
            if params.requests[..idx].iter().any(|prev| {
                prev.requester_principal() == req.requester_principal()
                    && prev.asset_root() == req.asset_root()
            }) {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
        }
        let _ = validate_pagination_bounds(
            params.page_offset,
            params.requests.len(),
            params.total_matching_requests,
            params.next_page_offset,
        )?;
        if let Some(ref proof) = params.state_proof {
            if !chain.requires_ct_jmt_and_receipt_proofs() {
                return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                    actual_chain: chain,
                });
            }
            if proof.settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::SettlementReferenceMismatch);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            page_offset: params.page_offset,
            total_matching_requests: params.total_matching_requests,
            next_page_offset: params.next_page_offset,
            requests: params.requests,
            state_proof: params.state_proof,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Returns `page_offset`.
    #[must_use]
    pub const fn page_offset(&self) -> u32 {
        self.page_offset
    }
    /// Returns `total_matching_requests`.
    #[must_use]
    pub const fn total_matching_requests(&self) -> u32 {
        self.total_matching_requests
    }
    /// Returns `next_page_offset`.
    #[must_use]
    pub const fn next_page_offset(&self) -> Option<u32> {
        self.next_page_offset
    }
    /// Borrows `requests`.
    #[must_use]
    pub fn requests(&self) -> &[GrantRequestRecordView] {
        &self.requests
    }
    /// Borrows optional `state_proof`.
    #[must_use]
    pub const fn state_proof(&self) -> Option<&CtJmtStateProofPacket> {
        self.state_proof.as_ref()
    }
}
