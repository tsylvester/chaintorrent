//! Boundary constructors and accessors for `EntitlementIntervalStateView`, `PaymentLockStateView`, and `EntitlementTransitionRecordView` (`LC-01`, `LC-02`, `LC-05`, `LC-08`–`LC-11`, `LC09`, `R11`, `R13`, `BS29`, `BS36`, `X33`).

use envelope_port::declaration::EnvelopeChannelRole;
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, IntervalIndex, IntervalIndexReceiptParams,
    ParameterSetDigest, ParameterSetDigestReceiptParams, PaymentAssetId,
    PaymentAssetIdFormDescriptor, PaymentAssetIdReceiptParams, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductReceiptParams,
};
use protocol_products::intent_and_voucher_forms::IntentNonce;
use protocol_products::merkle_commitment::MerkleRoot;

use super::authorization_views::validate_optional_nonzero_timestamp;
use super::interface::{EntitlementTransitionKind, PaymentLockStatus};
use super::interface_entitlements_and_accounts::{
    EntitlementIntervalStateView, EntitlementIntervalStateViewConstructorParams,
    EntitlementIntervalStateViewTryNewReturn, EntitlementTransitionRecordView,
    EntitlementTransitionRecordViewConstructorParams, EntitlementTransitionRecordViewTryNewReturn,
    PaymentLockStateView, PaymentLockStateViewConstructorParams, PaymentLockStateViewTryNewReturn,
};
use super::interface_error::{ChainLedgerViewError, InternalAdmissionReturn, InternalU64Return};
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::{
    is_all_zero, validate_entitlement_for_chain, validate_principal_for_chain,
};

fn decode_interval_u64(interval: &IntervalIndex) -> InternalU64Return {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .map(|v| v.interval)
        .map_err(ChainLedgerViewError::DeploymentIdentity)
}

fn recipient_public_key_capability(
    form: EnvelopePublicKeyFormDescriptor,
) -> InternalAdmissionReturn<AlgebraicCapabilityChoice> {
    match form {
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient => {
            Ok(AlgebraicCapabilityChoice::ModuleLweCat5)
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient => {
            Ok(AlgebraicCapabilityChoice::ModuleLweCat3)
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            Ok(AlgebraicCapabilityChoice::Bls12_381)
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            Ok(AlgebraicCapabilityChoice::Bn254)
        }
        EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient => {
            Ok(AlgebraicCapabilityChoice::DualModuleLweBls12_381)
        }
        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
                channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
            })
        }
    }
}

impl EntitlementIntervalStateView {
    /// Validates single-asset bearer entitlement interval invariants, disabled direct transfers, non-zero recorded envelope digest, recipient-only envelope key, and interval progression (`LC-02`, `LC-05`, `LC-08`, `LC-11`, `BS29`, `BS36`).
    pub fn try_new(
        params: EntitlementIntervalStateViewConstructorParams,
    ) -> EntitlementIntervalStateViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        validate_principal_for_chain(chain, &params.entitlement_contract)?;
        validate_entitlement_for_chain(chain, &params.entitlement_id)?;
        validate_principal_for_chain(chain, &params.holder_principal)?;
        let _ = params
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: params.parameter_set_digest.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if !params.direct_transfer_and_approval_disabled {
            return Err(ChainLedgerViewError::DirectTransferOrApprovalNotDisabled);
        }
        if is_all_zero(&params.recorded_envelope_digest) {
            return Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest);
        }
        let _ = validate_optional_nonzero_timestamp(params.valid_until_unix_seconds)?;

        let pk_form = params.holder_envelope_public_key.form_descriptor();
        let pk_capability = recipient_public_key_capability(pk_form)?;
        if !chain.admits_capability_choice(pk_capability) {
            return Err(
                ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                    capability: pk_capability,
                },
            );
        }
        let _ = params
            .holder_envelope_public_key
            .decode_receipt(EnvelopePublicKeyProductReceiptParams {
                accepted_form: pk_form,
            })
            .map_err(ChainLedgerViewError::EnvelopeForms)?;

        let interval_num = decode_interval_u64(&params.active_interval)?;
        match params.last_transition_kind {
            EntitlementTransitionKind::Mint | EntitlementTransitionKind::HolderGrant => {
                if interval_num != 0 {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
            EntitlementTransitionKind::ResaleLock | EntitlementTransitionKind::ReplacementSet => {
                if interval_num < 1 {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
        }

        Ok(Self {
            settlement_reference: params.settlement_reference,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            bound_asset_root: params.bound_asset_root,
            parameter_set_digest: params.parameter_set_digest,
            holder_principal: params.holder_principal,
            active_interval: params.active_interval,
            holder_envelope_public_key: params.holder_envelope_public_key,
            recorded_envelope_digest: params.recorded_envelope_digest,
            last_transition_kind: params.last_transition_kind,
            direct_transfer_and_approval_disabled: params.direct_transfer_and_approval_disabled,
            valid_until_unix_seconds: params.valid_until_unix_seconds,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }
    /// Borrows `entitlement_id`.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }
    /// Borrows `bound_asset_root`.
    #[must_use]
    pub const fn bound_asset_root(&self) -> &MerkleRoot {
        &self.bound_asset_root
    }
    /// Borrows `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }
    /// Borrows `holder_principal`.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }
    /// Borrows `active_interval`.
    #[must_use]
    pub const fn active_interval(&self) -> &IntervalIndex {
        &self.active_interval
    }
    /// Borrows `holder_envelope_public_key`.
    #[must_use]
    pub const fn holder_envelope_public_key(&self) -> &EnvelopePublicKeyProduct {
        &self.holder_envelope_public_key
    }
    /// Borrows `recorded_envelope_digest`.
    #[must_use]
    pub const fn recorded_envelope_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.recorded_envelope_digest
    }
    /// Returns `last_transition_kind`.
    #[must_use]
    pub const fn last_transition_kind(&self) -> EntitlementTransitionKind {
        self.last_transition_kind
    }
    /// Returns `direct_transfer_and_approval_disabled`.
    #[must_use]
    pub const fn direct_transfer_and_approval_disabled(&self) -> bool {
        self.direct_transfer_and_approval_disabled
    }
    /// Returns `valid_until_unix_seconds`.
    #[must_use]
    pub const fn valid_until_unix_seconds(&self) -> Option<u64> {
        self.valid_until_unix_seconds
    }
}

impl PaymentLockStateView {
    /// Validates distinct counterparties, `CAIP-19` `PaymentAssetId`, bounded published expiry, and truthful release/refund timestamps (`LC-05`, `LC-10`, `LC09`, `R11`, `R13`).
    pub fn try_new(
        params: PaymentLockStateViewConstructorParams,
    ) -> PaymentLockStateViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        validate_principal_for_chain(chain, &params.entitlement_contract)?;
        validate_entitlement_for_chain(chain, &params.entitlement_id)?;
        validate_principal_for_chain(chain, &params.seller_principal)?;
        validate_principal_for_chain(chain, &params.buyer_principal)?;
        validate_principal_for_chain(chain, &params.payment_adapter_contract)?;
        if params.seller_principal == params.buyer_principal {
            return Err(ChainLedgerViewError::InvalidPaymentLockBounds);
        }
        let asset_form = params.payment_asset.form_descriptor();
        match asset_form {
            PaymentAssetIdFormDescriptor::Caip19Native
            | PaymentAssetIdFormDescriptor::Caip19ContractAsset => {}
            PaymentAssetIdFormDescriptor::Digest => {
                return Err(ChainLedgerViewError::InvalidPaymentLockBounds);
            }
        }
        let _ = params
            .payment_asset
            .decode_receipt(PaymentAssetIdReceiptParams {
                accepted_form: asset_form,
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if params.opened_at_unix_seconds == 0
            || params.expires_at_unix_seconds <= params.opened_at_unix_seconds
        {
            return Err(ChainLedgerViewError::InvalidPaymentLockBounds);
        }
        match (
            params.lock_status,
            params.settled_or_refunded_at_unix_seconds,
        ) {
            (PaymentLockStatus::ActiveEscrowed, None) => {}
            (
                PaymentLockStatus::ReleasedOnDelivery | PaymentLockStatus::AutoRefundedAtBFreeze,
                Some(ts),
            ) if ts >= params.opened_at_unix_seconds => {}
            (PaymentLockStatus::RefundedAtExpiry, Some(ts))
                if ts >= params.expires_at_unix_seconds => {}
            (PaymentLockStatus::ActiveEscrowed, Some(_))
            | (
                PaymentLockStatus::ReleasedOnDelivery
                | PaymentLockStatus::AutoRefundedAtBFreeze
                | PaymentLockStatus::RefundedAtExpiry,
                _,
            ) => {
                return Err(ChainLedgerViewError::InvalidPaymentLockBounds);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            bound_asset_root: params.bound_asset_root,
            seller_principal: params.seller_principal,
            buyer_principal: params.buyer_principal,
            price_atomic: params.price_atomic,
            payment_asset: params.payment_asset,
            payment_adapter_contract: params.payment_adapter_contract,
            opened_at_unix_seconds: params.opened_at_unix_seconds,
            expires_at_unix_seconds: params.expires_at_unix_seconds,
            lock_status: params.lock_status,
            settled_or_refunded_at_unix_seconds: params.settled_or_refunded_at_unix_seconds,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }
    /// Borrows `entitlement_id`.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }
    /// Borrows `bound_asset_root`.
    #[must_use]
    pub const fn bound_asset_root(&self) -> &MerkleRoot {
        &self.bound_asset_root
    }
    /// Borrows `seller_principal`.
    #[must_use]
    pub const fn seller_principal(&self) -> &PrincipalId {
        &self.seller_principal
    }
    /// Borrows `buyer_principal`.
    #[must_use]
    pub const fn buyer_principal(&self) -> &PrincipalId {
        &self.buyer_principal
    }
    /// Returns `price_atomic`.
    #[must_use]
    pub const fn price_atomic(&self) -> u128 {
        self.price_atomic
    }
    /// Borrows `payment_asset`.
    #[must_use]
    pub const fn payment_asset(&self) -> &PaymentAssetId {
        &self.payment_asset
    }
    /// Borrows `payment_adapter_contract`.
    #[must_use]
    pub const fn payment_adapter_contract(&self) -> &PrincipalId {
        &self.payment_adapter_contract
    }
    /// Returns `opened_at_unix_seconds`.
    #[must_use]
    pub const fn opened_at_unix_seconds(&self) -> u64 {
        self.opened_at_unix_seconds
    }
    /// Returns `expires_at_unix_seconds`.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> u64 {
        self.expires_at_unix_seconds
    }
    /// Returns `lock_status`.
    #[must_use]
    pub const fn lock_status(&self) -> PaymentLockStatus {
        self.lock_status
    }
    /// Returns `settled_or_refunded_at_unix_seconds`.
    #[must_use]
    pub const fn settled_or_refunded_at_unix_seconds(&self) -> Option<u64> {
        self.settled_or_refunded_at_unix_seconds
    }
}

impl EntitlementTransitionRecordView {
    /// Validates delivery-only `T3` transition progression, post-final-state reentrancy guard, non-zero recorded envelope digest, `BS29` verifier policy, and non-zero chain-width `unsigned_txid` (`LC-02`, `LC-05`, `LC-11`, `BS29`, `X33`).
    pub fn try_new(
        params: EntitlementTransitionRecordViewConstructorParams,
    ) -> EntitlementTransitionRecordViewTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        validate_principal_for_chain(chain, &params.entitlement_contract)?;
        validate_entitlement_for_chain(chain, &params.source_entitlement_id)?;
        validate_entitlement_for_chain(chain, &params.target_entitlement_id)?;
        validate_principal_for_chain(chain, &params.new_holder)?;
        if let Some(ref prev_holder) = params.previous_holder {
            validate_principal_for_chain(chain, prev_holder)?;
        }
        let _ = params
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: params.parameter_set_digest.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        if !params.reentrancy_guard_post_final_state {
            return Err(ChainLedgerViewError::ReentrancyGuardNotPostFinalState);
        }
        if is_all_zero(&params.recorded_envelope_digest) {
            return Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest);
        }
        if params.verifier_form.statement_version() != params.statement_version {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        let verifier_cap = params.verifier_form.capability_choice();
        if !chain.admits_capability_choice(verifier_cap) {
            return Err(
                ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                    capability: verifier_cap,
                },
            );
        }
        let expected_txid_bytes = chain.block_and_tx_hash_byte_width();
        if params.unsigned_txid.len() != expected_txid_bytes {
            return Err(ChainLedgerViewError::InvalidUnsignedTxidWidth {
                chain,
                actual_bytes: params.unsigned_txid.len(),
            });
        }
        if is_all_zero(&params.unsigned_txid) {
            return Err(ChainLedgerViewError::AllZeroUnsignedTxid);
        }

        let new_int = decode_interval_u64(&params.new_interval)?;
        let prev_int = match params.previous_interval.as_ref() {
            Some(prev) => Some(decode_interval_u64(prev)?),
            None => None,
        };
        match params.transition_kind {
            EntitlementTransitionKind::Mint => {
                if params.source_entitlement_id != params.target_entitlement_id
                    || prev_int.is_some()
                    || new_int != 0
                    || params.previous_holder.is_some()
                {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
            EntitlementTransitionKind::HolderGrant => {
                if params.source_entitlement_id == params.target_entitlement_id
                    || prev_int.is_none()
                    || new_int != 0
                    || params.previous_holder.as_ref() == Some(&params.new_holder)
                    || params.previous_holder.is_none()
                {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
            EntitlementTransitionKind::ResaleLock => {
                let Some(prev_val) = prev_int else {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                };
                let expected_new = prev_val
                    .checked_add(1)
                    .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
                if params.source_entitlement_id != params.target_entitlement_id
                    || new_int != expected_new
                    || params.previous_holder.as_ref() == Some(&params.new_holder)
                    || params.previous_holder.is_none()
                {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
            EntitlementTransitionKind::ReplacementSet => {
                let Some(prev_val) = prev_int else {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                };
                let expected_new = prev_val
                    .checked_add(1)
                    .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
                if params.source_entitlement_id != params.target_entitlement_id
                    || new_int != expected_new
                    || params.previous_holder.as_ref() != Some(&params.new_holder)
                {
                    return Err(ChainLedgerViewError::InvalidTransitionIntervalProgression);
                }
            }
        }

        Ok(Self {
            settlement_reference: params.settlement_reference,
            transition_kind: params.transition_kind,
            entitlement_contract: params.entitlement_contract,
            bound_asset_root: params.bound_asset_root,
            parameter_set_digest: params.parameter_set_digest,
            source_entitlement_id: params.source_entitlement_id,
            target_entitlement_id: params.target_entitlement_id,
            previous_interval: params.previous_interval,
            new_interval: params.new_interval,
            previous_holder: params.previous_holder,
            new_holder: params.new_holder,
            explicit_intent_nonce: params.explicit_intent_nonce,
            statement_version: params.statement_version,
            verifier_form: params.verifier_form,
            recorded_envelope_digest: params.recorded_envelope_digest,
            reentrancy_guard_post_final_state: params.reentrancy_guard_post_final_state,
            unsigned_txid: params.unsigned_txid,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Returns `transition_kind`.
    #[must_use]
    pub const fn transition_kind(&self) -> EntitlementTransitionKind {
        self.transition_kind
    }
    /// Borrows `entitlement_contract`.
    #[must_use]
    pub const fn entitlement_contract(&self) -> &PrincipalId {
        &self.entitlement_contract
    }
    /// Borrows `bound_asset_root`.
    #[must_use]
    pub const fn bound_asset_root(&self) -> &MerkleRoot {
        &self.bound_asset_root
    }
    /// Borrows `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.parameter_set_digest
    }
    /// Borrows `source_entitlement_id`.
    #[must_use]
    pub const fn source_entitlement_id(&self) -> &EntitlementId {
        &self.source_entitlement_id
    }
    /// Borrows `target_entitlement_id`.
    #[must_use]
    pub const fn target_entitlement_id(&self) -> &EntitlementId {
        &self.target_entitlement_id
    }
    /// Borrows `previous_interval`.
    #[must_use]
    pub const fn previous_interval(&self) -> Option<&IntervalIndex> {
        self.previous_interval.as_ref()
    }
    /// Borrows `new_interval`.
    #[must_use]
    pub const fn new_interval(&self) -> &IntervalIndex {
        &self.new_interval
    }
    /// Borrows `previous_holder`.
    #[must_use]
    pub const fn previous_holder(&self) -> Option<&PrincipalId> {
        self.previous_holder.as_ref()
    }
    /// Borrows `new_holder`.
    #[must_use]
    pub const fn new_holder(&self) -> &PrincipalId {
        &self.new_holder
    }
    /// Returns `explicit_intent_nonce`.
    #[must_use]
    pub const fn explicit_intent_nonce(&self) -> IntentNonce {
        self.explicit_intent_nonce
    }
    /// Returns `statement_version`.
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_version
    }
    /// Returns `verifier_form`.
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }
    /// Borrows `recorded_envelope_digest`.
    #[must_use]
    pub const fn recorded_envelope_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.recorded_envelope_digest
    }
    /// Returns `reentrancy_guard_post_final_state`.
    #[must_use]
    pub const fn reentrancy_guard_post_final_state(&self) -> bool {
        self.reentrancy_guard_post_final_state
    }
    /// Borrows `unsigned_txid`.
    #[must_use]
    pub fn unsigned_txid(&self) -> &[u8] {
        &self.unsigned_txid
    }
}
