//! Boundary constructors and accessors for `AliasBindingRecordView`, `AssetParameterSetRecordView`, `EscrowAndClaimStateView`, and `EntitlementSupplyStateView` (`LC-01`, `LC-03`, `LC-07`–`LC-10`, `R10`, `BS36`, `X33`).

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, MAX_ATTESTED_STATEMENT_BYTES, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, ParameterSetProduct, ParameterSetProductReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams,
    DeploymentId, DeploymentIdReceiptParams, EVM_UINT256_ENTITLEMENT_ID_BYTES, ParameterSetDigest,
    ParameterSetDigestReceiptParams, PaymentAssetKindIdentifier, PrincipalId,
    PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{ClaimProofClassIdentifier, VoucherNonce};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentReceiptParams, SignatureSchemeId,
};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{MAX_ALIAS_OPAQUE_KEY_BYTES, ParameterSetLifecycleState};
use super::interface_assets::{
    AliasBindingRecordView, AliasBindingRecordViewConstructorParams,
    AliasBindingRecordViewTryNewReturn, AssetParameterSetRecordView,
    AssetParameterSetRecordViewConstructorParams, AssetParameterSetRecordViewTryNewReturn,
    EntitlementSupplyStateView, EntitlementSupplyStateViewConstructorParams,
    EntitlementSupplyStateViewTryNewReturn, EscrowAndClaimStateView,
    EscrowAndClaimStateViewConstructorParams, EscrowAndClaimStateViewTryNewReturn,
};
use super::interface_error::ChainLedgerViewError;
use super::references_and_auth::is_all_zero;

impl AliasBindingRecordView {
    /// Validates non-zero `namespace_id`, `1..=256` `opaque_key`, and `UpstreamAttestationPresence` field parity (`LC-01`).
    pub fn try_new(
        params: AliasBindingRecordViewConstructorParams,
    ) -> AliasBindingRecordViewTryNewReturn {
        if is_all_zero(&params.namespace_id) {
            return Err(ChainLedgerViewError::InvalidAliasBindingRecord);
        }
        if params.opaque_key.is_empty() || params.opaque_key.len() > MAX_ALIAS_OPAQUE_KEY_BYTES {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_ALIAS_OPAQUE_KEY_BYTES,
                actual_items: params.opaque_key.len(),
            });
        }
        match params.attestation_presence {
            UpstreamAttestationPresence::SignedSourceStatement => {
                if params.source_signer_scheme.is_none() {
                    return Err(ChainLedgerViewError::InvalidAliasBindingRecord);
                }
                match params.source_key_commitment {
                    Some(ref commit) if !is_all_zero(commit) => {}
                    Some(_) | None => return Err(ChainLedgerViewError::InvalidAliasBindingRecord),
                }
                if params.signed_statement_bytes.is_empty()
                    || params.signed_statement_bytes.len() > MAX_ATTESTED_STATEMENT_BYTES
                    || is_all_zero(&params.signed_statement_bytes)
                {
                    return Err(ChainLedgerViewError::InvalidAliasBindingRecord);
                }
            }
            UpstreamAttestationPresence::RecordedAbsence => {
                if params.source_signer_scheme.is_some()
                    || params.source_key_commitment.is_some()
                    || !params.signed_statement_bytes.is_empty()
                {
                    return Err(ChainLedgerViewError::InvalidAliasBindingRecord);
                }
            }
        }
        Ok(Self {
            namespace_id: params.namespace_id,
            opaque_key: params.opaque_key,
            append_sequence: params.append_sequence,
            bound_asset_root: params.bound_asset_root,
            attestation_presence: params.attestation_presence,
            source_signer_scheme: params.source_signer_scheme,
            source_key_commitment: params.source_key_commitment,
            signed_statement_bytes: params.signed_statement_bytes,
            recorded_at_block_height: params.recorded_at_block_height,
        })
    }

    /// Borrows `namespace_id`.
    #[must_use]
    pub const fn namespace_id(&self) -> &[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] {
        &self.namespace_id
    }
    /// Borrows `opaque_key`.
    #[must_use]
    pub fn opaque_key(&self) -> &[u8] {
        &self.opaque_key
    }
    /// Returns `append_sequence`.
    #[must_use]
    pub const fn append_sequence(&self) -> u64 {
        self.append_sequence
    }
    /// Borrows `bound_asset_root`.
    #[must_use]
    pub const fn bound_asset_root(&self) -> &MerkleRoot {
        &self.bound_asset_root
    }
    /// Returns `attestation_presence`.
    #[must_use]
    pub const fn attestation_presence(&self) -> UpstreamAttestationPresence {
        self.attestation_presence
    }
    /// Returns `source_signer_scheme`.
    #[must_use]
    pub const fn source_signer_scheme(&self) -> Option<SignatureSchemeId> {
        self.source_signer_scheme
    }
    /// Borrows `source_key_commitment`.
    #[must_use]
    pub const fn source_key_commitment(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.source_key_commitment.as_ref()
    }
    /// Borrows `signed_statement_bytes`.
    #[must_use]
    pub fn signed_statement_bytes(&self) -> &[u8] {
        &self.signed_statement_bytes
    }
    /// Returns `recorded_at_block_height`.
    #[must_use]
    pub const fn recorded_at_block_height(&self) -> u64 {
        self.recorded_at_block_height
    }
}

impl AssetParameterSetRecordView {
    /// Validates `ParameterSetProduct` receipt decoding, `ParameterSetDigest`/`CredentialForm`/`IdentityScope` parity, and zero live entitlements when retired (`LC-01`, `LC-08`, `LC-09`).
    pub fn try_new(
        params: AssetParameterSetRecordViewConstructorParams,
    ) -> AssetParameterSetRecordViewTryNewReturn {
        let _ = params
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: params.parameter_set_digest.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let _ = params
            .compatibility_suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: params.compatibility_suite_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let decoded_ps = params
            .parameter_set
            .decode_receipt(ParameterSetProductReceiptParams {
                accepted_form: params.parameter_set.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::CredentialForms)?;
        if decoded_ps.parameter_set_digest() != &params.parameter_set_digest
            || decoded_ps.credential_form() != params.credential_form
            || params.credential_form.identity_scope() != params.identity_scope
        {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if params.lifecycle_state == ParameterSetLifecycleState::RetiredZeroLiveEntitlements
            && params.live_entitlement_count > 0
        {
            return Err(
                ChainLedgerViewError::RetiredParameterSetHasLiveEntitlements {
                    live_entitlement_count: params.live_entitlement_count,
                },
            );
        }
        Ok(Self {
            asset_root: params.asset_root,
            parameter_set_digest: params.parameter_set_digest,
            compatibility_suite_id: params.compatibility_suite_id,
            parameter_set: params.parameter_set,
            credential_form: params.credential_form,
            identity_scope: params.identity_scope,
            lifecycle_state: params.lifecycle_state,
            live_entitlement_count: params.live_entitlement_count,
            registered_at_block_height: params.registered_at_block_height,
        })
    }

    /// Borrows `asset_root`.
    #[must_use]
    pub const fn asset_root(&self) -> &MerkleRoot {
        &self.asset_root
    }
    /// Borrows `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }
    /// Borrows `compatibility_suite_id`.
    #[must_use]
    pub const fn compatibility_suite_id(&self) -> &CompatibilitySuiteId {
        &self.compatibility_suite_id
    }
    /// Borrows `parameter_set`.
    #[must_use]
    pub const fn parameter_set(&self) -> &ParameterSetProduct {
        &self.parameter_set
    }
    /// Returns `credential_form`.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }
    /// Returns `identity_scope`.
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.identity_scope
    }
    /// Returns `lifecycle_state`.
    #[must_use]
    pub const fn lifecycle_state(&self) -> ParameterSetLifecycleState {
        self.lifecycle_state
    }
    /// Returns `live_entitlement_count`.
    #[must_use]
    pub const fn live_entitlement_count(&self) -> u64 {
        self.live_entitlement_count
    }
    /// Returns `registered_at_block_height`.
    #[must_use]
    pub const fn registered_at_block_height(&self) -> u64 {
        self.registered_at_block_height
    }
}

impl EscrowAndClaimStateView {
    /// Validates `$0.00` `FirstFinderEscrow` invariants and explicit `VoucherNonce` + `ML-DSA-87` `PqKeyCommitment` claim settlement (`LC-01`, `LC-03`, `LC-07`, `X33`).
    pub fn try_new(
        params: EscrowAndClaimStateViewConstructorParams,
    ) -> EscrowAndClaimStateViewTryNewReturn {
        if params.authority_posture == DeploymentAuthorityPosture::FirstFinderEscrow
            && (!params.escrowed_at_zero_price || params.claimed_from_escrow)
        {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }
        if params.claimed_from_escrow && !params.escrowed_at_zero_price {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }
        let requires_bootstrap = params.authority_posture
            == DeploymentAuthorityPosture::FirstFinderEscrow
            || params.claimed_from_escrow;
        if params.bootstrap_deployment_id.is_some()
            != params.bootstrap_parameter_set_digest.is_some()
        {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }
        if requires_bootstrap && params.bootstrap_deployment_id.is_none() {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }
        if let Some(ref dep_id) = params.bootstrap_deployment_id {
            let _ = dep_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                })
                .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        }
        if let Some(ref pset_digest) = params.bootstrap_parameter_set_digest {
            let _ = pset_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: pset_digest.form_descriptor(),
                })
                .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        }
        if params.claimed_from_escrow {
            match params.claim_verifier_key_id {
                Some(ref vk) if !is_all_zero(vk) => {}
                Some(_) | None => return Err(ChainLedgerViewError::InvalidEscrowOrClaimState),
            }
            if params.settled_claim_voucher_nonce.is_none() || params.claim_proof_class.is_none() {
                return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
            }
            let Some(ref principal) = params.claimed_authority_principal else {
                return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
            };
            let _ = principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: principal.form_descriptor(),
                })
                .map_err(ChainLedgerViewError::DeploymentIdentity)?;
            let Some(ref pq_anchor) = params.claimed_authority_pq_commitment else {
                return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
            };
            let _ = pq_anchor
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: pq_anchor.form_descriptor(),
                })
                .map_err(ChainLedgerViewError::KeyCommitment)?;
        } else if params.claim_verifier_key_id.is_some()
            || params.settled_claim_voucher_nonce.is_some()
            || params.claim_proof_class.is_some()
            || params.claimed_authority_principal.is_some()
            || params.claimed_authority_pq_commitment.is_some()
        {
            return Err(ChainLedgerViewError::InvalidEscrowOrClaimState);
        }

        Ok(Self {
            authority_posture: params.authority_posture,
            claimed_from_escrow: params.claimed_from_escrow,
            escrowed_at_zero_price: params.escrowed_at_zero_price,
            bootstrap_deployment_id: params.bootstrap_deployment_id,
            bootstrap_parameter_set_digest: params.bootstrap_parameter_set_digest,
            claim_verifier_key_id: params.claim_verifier_key_id,
            settled_claim_voucher_nonce: params.settled_claim_voucher_nonce,
            claim_proof_class: params.claim_proof_class,
            claimed_authority_principal: params.claimed_authority_principal,
            claimed_authority_pq_commitment: params.claimed_authority_pq_commitment,
        })
    }

    /// Returns `authority_posture`.
    #[must_use]
    pub const fn authority_posture(&self) -> DeploymentAuthorityPosture {
        self.authority_posture
    }
    /// Returns `claimed_from_escrow`.
    #[must_use]
    pub const fn claimed_from_escrow(&self) -> bool {
        self.claimed_from_escrow
    }
    /// Returns `escrowed_at_zero_price`.
    #[must_use]
    pub const fn escrowed_at_zero_price(&self) -> bool {
        self.escrowed_at_zero_price
    }
    /// Borrows `bootstrap_deployment_id`.
    #[must_use]
    pub const fn bootstrap_deployment_id(&self) -> Option<&DeploymentId> {
        self.bootstrap_deployment_id.as_ref()
    }
    /// Borrows `bootstrap_parameter_set_digest`.
    #[must_use]
    pub const fn bootstrap_parameter_set_digest(&self) -> Option<&ParameterSetDigest> {
        self.bootstrap_parameter_set_digest.as_ref()
    }
    /// Borrows `claim_verifier_key_id`.
    #[must_use]
    pub const fn claim_verifier_key_id(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.claim_verifier_key_id.as_ref()
    }
    /// Returns `settled_claim_voucher_nonce`.
    #[must_use]
    pub const fn settled_claim_voucher_nonce(&self) -> Option<VoucherNonce> {
        self.settled_claim_voucher_nonce
    }
    /// Returns `claim_proof_class`.
    #[must_use]
    pub const fn claim_proof_class(&self) -> Option<ClaimProofClassIdentifier> {
        self.claim_proof_class
    }
    /// Borrows `claimed_authority_principal`.
    #[must_use]
    pub const fn claimed_authority_principal(&self) -> Option<&PrincipalId> {
        self.claimed_authority_principal.as_ref()
    }
    /// Borrows `claimed_authority_pq_commitment`.
    #[must_use]
    pub const fn claimed_authority_pq_commitment(&self) -> Option<&PqKeyCommitment> {
        self.claimed_authority_pq_commitment.as_ref()
    }
}

impl EntitlementSupplyStateView {
    /// Enforces dynamic post-registration unbounded entitlement supply (`has_protocol_supply_cap == false`, `active_live_count <= minted_count`, and `(unit_price_atomic > 0) == payment_asset_kind.is_some()`, `R10`, `LC-10`).
    pub fn try_new(
        params: EntitlementSupplyStateViewConstructorParams,
    ) -> EntitlementSupplyStateViewTryNewReturn {
        if params.has_protocol_supply_cap {
            return Err(ChainLedgerViewError::ProtocolSupplyCapForbidden);
        }
        if params.active_live_count > params.minted_count {
            return Err(ChainLedgerViewError::SupplyCountInconsistent);
        }
        let is_priced = params.unit_price_atomic > 0;
        if is_priced != params.payment_asset_kind.is_some() {
            return Err(ChainLedgerViewError::SupplyCountInconsistent);
        }
        Ok(Self {
            minting_enabled: params.minting_enabled,
            minted_count: params.minted_count,
            active_live_count: params.active_live_count,
            has_protocol_supply_cap: params.has_protocol_supply_cap,
            unit_price_atomic: params.unit_price_atomic,
            payment_asset_kind: params.payment_asset_kind,
        })
    }

    /// Returns `minting_enabled`.
    #[must_use]
    pub const fn minting_enabled(&self) -> bool {
        self.minting_enabled
    }
    /// Returns `minted_count`.
    #[must_use]
    pub const fn minted_count(&self) -> u64 {
        self.minted_count
    }
    /// Returns `active_live_count`.
    #[must_use]
    pub const fn active_live_count(&self) -> u64 {
        self.active_live_count
    }
    /// Returns `has_protocol_supply_cap`.
    #[must_use]
    pub const fn has_protocol_supply_cap(&self) -> bool {
        self.has_protocol_supply_cap
    }
    /// Returns `unit_price_atomic`.
    #[must_use]
    pub const fn unit_price_atomic(&self) -> u128 {
        self.unit_price_atomic
    }
    /// Returns `payment_asset_kind`.
    #[must_use]
    pub const fn payment_asset_kind(&self) -> Option<PaymentAssetKindIdentifier> {
        self.payment_asset_kind
    }
}
