//! Boundary constructors and accessors for `AccountDeviceSignerEntry`, `RegisteredEnvelopeKeyRecordView`, and `ChainAccountStateView` (`LC-01`, `LC-08`, `LC-13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).

use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdReceiptParams,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, PrincipalId, PrincipalIdReceiptParams,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyProduct, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyView, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::IntentNonce;
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorReceiptParams, HandshakeKeyCommitment,
    HandshakeKeyCommitmentReceiptParams, PqKeyCommitment, PqKeyCommitmentReceiptParams,
    SignatureSchemeId,
};

use super::interface::{
    BFreezeContinuityPosture, ChainIdentifier, MAX_ACCOUNT_DEVICE_SIGNERS,
    MAX_ACCOUNT_REGISTERED_ENVELOPE_KEYS,
};
use super::interface_entitlements_and_accounts::{
    AccountDeviceSignerEntry, AccountDeviceSignerEntryConstructorParams,
    AccountDeviceSignerEntryTryNewReturn, ChainAccountStateView,
    ChainAccountStateViewConstructorParams, ChainAccountStateViewTryNewReturn,
    RegisteredEnvelopeKeyRecordView, RegisteredEnvelopeKeyRecordViewConstructorParams,
    RegisteredEnvelopeKeyRecordViewTryNewReturn,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::{
    chain_from_principal_form, is_all_zero, validate_principal_for_chain,
};

impl AccountDeviceSignerEntry {
    /// Validates `HandshakeKeyCommitment` receipt decoding, `Chain_PQ` post-quantum signer policy, `ML-DSA-87`-only post-quantum rotation authority (`X33`), non-zero role/mask, and admission/revocation timestamps (`LC-13`, `BS29`, `X33`).
    pub fn try_new(
        params: AccountDeviceSignerEntryConstructorParams,
    ) -> AccountDeviceSignerEntryTryNewReturn {
        let hk_view = params
            .handshake_key_commitment
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: params.handshake_key_commitment.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;
        if hk_view.scheme_id != params.scheme_id {
            return Err(ChainLedgerViewError::InvalidAccountSignerState);
        }
        if params.chain_identifier == ChainIdentifier::ChainPq
            && !params.scheme_id.is_post_quantum_or_hybrid()
        {
            return Err(ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
                scheme_id: params.scheme_id,
            });
        }
        let expected_rotation_authority =
            params.scheme_id.has_pq_rotation_and_migration_authority()
                && params.has_control_branch_permission;
        if params.has_pq_rotation_authority != expected_rotation_authority {
            return Err(ChainLedgerViewError::InvalidPqRotationAuthorityFlag {
                scheme_id: params.scheme_id,
            });
        }
        if params.role_wire_code == 0 || is_all_zero(&params.permissions_mask) {
            return Err(ChainLedgerViewError::InvalidAccountSignerState);
        }
        if params.admitted_at_unix_seconds == 0 {
            return Err(ChainLedgerViewError::ZeroTimestamp);
        }
        if let Some(revoked_ts) = params.revoked_at_unix_seconds
            && revoked_ts < params.admitted_at_unix_seconds
        {
            return Err(ChainLedgerViewError::InvalidAccountSignerState);
        }
        Ok(Self {
            chain_identifier: params.chain_identifier,
            scheme_id: params.scheme_id,
            handshake_key_commitment: params.handshake_key_commitment,
            role_wire_code: params.role_wire_code,
            permissions_mask: params.permissions_mask,
            has_control_branch_permission: params.has_control_branch_permission,
            has_pq_rotation_authority: params.has_pq_rotation_authority,
            admitted_at_unix_seconds: params.admitted_at_unix_seconds,
            revoked_at_unix_seconds: params.revoked_at_unix_seconds,
        })
    }

    /// Returns whether this device signer is currently unrevoked (`revoked_at_unix_seconds.is_none()`).
    #[must_use]
    pub const fn is_currently_active(&self) -> bool {
        self.revoked_at_unix_seconds.is_none()
    }

    /// Returns `chain_identifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
    }
    /// Returns `scheme_id`.
    #[must_use]
    pub const fn scheme_id(&self) -> SignatureSchemeId {
        self.scheme_id
    }
    /// Borrows `handshake_key_commitment`.
    #[must_use]
    pub const fn handshake_key_commitment(&self) -> &HandshakeKeyCommitment {
        &self.handshake_key_commitment
    }
    /// Returns `role_wire_code`.
    #[must_use]
    pub const fn role_wire_code(&self) -> u8 {
        self.role_wire_code
    }
    /// Borrows `permissions_mask`.
    #[must_use]
    pub const fn permissions_mask(&self) -> &[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] {
        &self.permissions_mask
    }
    /// Returns `has_control_branch_permission`.
    #[must_use]
    pub const fn has_control_branch_permission(&self) -> bool {
        self.has_control_branch_permission
    }
    /// Returns `has_pq_rotation_authority`.
    #[must_use]
    pub const fn has_pq_rotation_authority(&self) -> bool {
        self.has_pq_rotation_authority
    }
    /// Returns `admitted_at_unix_seconds`.
    #[must_use]
    pub const fn admitted_at_unix_seconds(&self) -> u64 {
        self.admitted_at_unix_seconds
    }
    /// Returns `revoked_at_unix_seconds`.
    #[must_use]
    pub const fn revoked_at_unix_seconds(&self) -> Option<u64> {
        self.revoked_at_unix_seconds
    }
}

impl RegisteredEnvelopeKeyRecordView {
    /// Validates recipient-delivery-only `EnvelopeIdentifier`, `Chain_PQ` post-quantum algebra policy (`BS29`), PoP form parity (`LC-08`), non-zero key digest, and `EnvelopePublicKeyProduct` suite binding.
    pub fn try_new(
        params: RegisteredEnvelopeKeyRecordViewConstructorParams,
    ) -> RegisteredEnvelopeKeyRecordViewTryNewReturn {
        let _ = params
            .account_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: params.account_principal.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let _ = params
            .compatibility_suite_id
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: params.compatibility_suite_id.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let role = params.envelope_member.channel_role();
        if role != EnvelopeChannelRole::RecipientDelivery {
            return Err(ChainLedgerViewError::NonRecipientEnvelopeChannel { channel_role: role });
        }
        let chain = chain_from_principal_form(params.account_principal.form_descriptor());
        if let Some(capability) = params.envelope_member.capability_choice()
            && !chain.admits_capability_choice(capability)
        {
            return Err(
                ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq { capability },
            );
        }
        if params.envelope_algebra != params.envelope_member.envelope_algebra()
            || params.verified_pop_form != params.envelope_member.pop_statement_form()
            || is_all_zero(&params.public_key_digest)
        {
            return Err(ChainLedgerViewError::InvalidRegisteredEnvelopeKeyState);
        }
        let pk_view = params
            .public_key
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: params.envelope_member.public_key_form(),
            })
            .map_err(ChainLedgerViewError::EnvelopeForms)?;
        let decoded_suite = match pk_view {
            EnvelopePublicKeyView::ModuleLweCat5Recipient(v)
            | EnvelopePublicKeyView::ModuleLweCat3Recipient(v) => v.suite_id,
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => v.suite_id,
            EnvelopePublicKeyView::ElGamalBn254Recipient(v) => v.suite_id,
            EnvelopePublicKeyView::AlternativeDDualRecipient(v) => v.suite_id,
            EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
            | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => {
                return Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
                    channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
                });
            }
        };
        if decoded_suite != params.compatibility_suite_id {
            return Err(ChainLedgerViewError::InvalidRegisteredEnvelopeKeyState);
        }
        Ok(Self {
            account_principal: params.account_principal,
            compatibility_suite_id: params.compatibility_suite_id,
            envelope_member: params.envelope_member,
            envelope_algebra: params.envelope_algebra,
            public_key: params.public_key,
            verified_pop_form: params.verified_pop_form,
            public_key_digest: params.public_key_digest,
            registered_at_block_height: params.registered_at_block_height,
        })
    }

    /// Borrows `account_principal`.
    #[must_use]
    pub const fn account_principal(&self) -> &PrincipalId {
        &self.account_principal
    }
    /// Borrows `compatibility_suite_id`.
    #[must_use]
    pub const fn compatibility_suite_id(&self) -> &CompatibilitySuiteId {
        &self.compatibility_suite_id
    }
    /// Returns `envelope_member`.
    #[must_use]
    pub const fn envelope_member(&self) -> EnvelopeIdentifier {
        self.envelope_member
    }
    /// Returns `envelope_algebra`.
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }
    /// Borrows `public_key`.
    #[must_use]
    pub const fn public_key(&self) -> &EnvelopePublicKeyProduct {
        &self.public_key
    }
    /// Returns `verified_pop_form`.
    #[must_use]
    pub const fn verified_pop_form(&self) -> PopStatementFormDescriptor {
        self.verified_pop_form
    }
    /// Borrows `public_key_digest`.
    #[must_use]
    pub const fn public_key_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.public_key_digest
    }
    /// Returns `registered_at_block_height`.
    #[must_use]
    pub const fn registered_at_block_height(&self) -> u64 {
        self.registered_at_block_height
    }
}

impl ChainAccountStateView {
    /// Validates `IdentityAccount` chain principal width, `ML-DSA-87` `PqKeyCommitment` anchor, `DidDocumentAnchor`, bounded distinct device signers with at least one active control-branch signer, and suite-distinct registered recipient envelope keys (`LC-01`, `LC-08`, `LC-13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).
    pub fn try_new(
        params: ChainAccountStateViewConstructorParams,
    ) -> ChainAccountStateViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        validate_principal_for_chain(chain, &params.account_principal)?;
        let primary_hk = params
            .primary_handshake_key
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: params.primary_handshake_key.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;
        if chain == ChainIdentifier::ChainPq && !primary_hk.scheme_id.is_post_quantum_or_hybrid() {
            return Err(ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
                scheme_id: primary_hk.scheme_id,
            });
        }
        let _ = params
            .pq_key_commitment
            .decode_receipt(PqKeyCommitmentReceiptParams {
                accepted_form: params.pq_key_commitment.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;
        let _ = params
            .did_document_anchor
            .decode_receipt(DidDocumentAnchorReceiptParams {
                accepted_form: params.did_document_anchor.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::KeyCommitment)?;

        if params.device_signers.is_empty()
            || params.device_signers.len() > MAX_ACCOUNT_DEVICE_SIGNERS
        {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_ACCOUNT_DEVICE_SIGNERS,
                actual_items: params.device_signers.len(),
            });
        }
        let mut has_active_control_signer = false;
        for (idx, signer) in params.device_signers.iter().enumerate() {
            if signer.chain_identifier() != chain {
                return Err(ChainLedgerViewError::ChainIdentifierMismatch {
                    expected: chain,
                    actual: signer.chain_identifier(),
                });
            }
            if params.device_signers[..idx]
                .iter()
                .any(|prev| prev.handshake_key_commitment() == signer.handshake_key_commitment())
            {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
            if signer.is_currently_active() && signer.has_control_branch_permission() {
                has_active_control_signer = true;
            }
        }
        if !has_active_control_signer {
            return Err(ChainLedgerViewError::InvalidAccountSignerState);
        }

        if params.registered_envelope_keys.len() > MAX_ACCOUNT_REGISTERED_ENVELOPE_KEYS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_ACCOUNT_REGISTERED_ENVELOPE_KEYS,
                actual_items: params.registered_envelope_keys.len(),
            });
        }
        for (idx, env_key) in params.registered_envelope_keys.iter().enumerate() {
            if env_key.account_principal() != &params.account_principal {
                return Err(ChainLedgerViewError::InvalidRegisteredEnvelopeKeyState);
            }
            if params.registered_envelope_keys[..idx]
                .iter()
                .any(|prev| prev.compatibility_suite_id() == env_key.compatibility_suite_id())
            {
                return Err(ChainLedgerViewError::DuplicateCollectionKey);
            }
        }

        Ok(Self {
            settlement_reference: params.settlement_reference,
            account_principal: params.account_principal,
            primary_handshake_key: params.primary_handshake_key,
            pq_key_commitment: params.pq_key_commitment,
            did_document_anchor: params.did_document_anchor,
            next_intent_nonce: params.next_intent_nonce,
            b_freeze_continuity: params.b_freeze_continuity,
            device_signers: params.device_signers,
            registered_envelope_keys: params.registered_envelope_keys,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `account_principal`.
    #[must_use]
    pub const fn account_principal(&self) -> &PrincipalId {
        &self.account_principal
    }
    /// Borrows `primary_handshake_key`.
    #[must_use]
    pub const fn primary_handshake_key(&self) -> &HandshakeKeyCommitment {
        &self.primary_handshake_key
    }
    /// Borrows `pq_key_commitment`.
    #[must_use]
    pub const fn pq_key_commitment(&self) -> &PqKeyCommitment {
        &self.pq_key_commitment
    }
    /// Borrows `did_document_anchor`.
    #[must_use]
    pub const fn did_document_anchor(&self) -> &DidDocumentAnchor {
        &self.did_document_anchor
    }
    /// Returns `next_intent_nonce`.
    #[must_use]
    pub const fn next_intent_nonce(&self) -> IntentNonce {
        self.next_intent_nonce
    }
    /// Returns `b_freeze_continuity`.
    #[must_use]
    pub const fn b_freeze_continuity(&self) -> BFreezeContinuityPosture {
        self.b_freeze_continuity
    }
    /// Borrows `device_signers`.
    #[must_use]
    pub fn device_signers(&self) -> &[AccountDeviceSignerEntry] {
        &self.device_signers
    }
    /// Borrows `registered_envelope_keys`.
    #[must_use]
    pub fn registered_envelope_keys(&self) -> &[RegisteredEnvelopeKeyRecordView] {
        &self.registered_envelope_keys
    }
}
