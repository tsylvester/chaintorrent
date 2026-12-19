//! Constructors and accessors for `< 4 KiB` `Chain_PQ` `CT-JMT-512` state proofs, `receipts_root_64B` event-log proofs, proof bundles, archive `E_n` lookup keys, and recovered archive envelopes (`LC-05`, `LC-06`, `LC-11`, `BS29`).

use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, IntervalIndex, IntervalIndexReceiptParams,
    ParameterSetDigest, ParameterSetDigestReceiptParams, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductReceiptParams, EnvelopeView,
};
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::{
    ArchiveEnvelopeSourceKind, CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, ChainIdentifier,
    MAX_ANCESTRY_MMR_PEAK_BYTES, MAX_AUTHORIZATION_BATCH_PAGE_ITEMS, MAX_CT_PROOF_PACKET_BYTES,
    MAX_RECEIPT_EVENT_DATA_BYTES, MAX_RECEIPT_EVENT_TOPICS,
};
use super::interface_error::ChainLedgerViewError;
use super::interface_proofs_and_resources::{
    ArchiveEnvelopeLookupKey, ArchiveEnvelopeLookupKeyConstructorParams,
    ArchiveEnvelopeLookupKeyTryNewReturn, ChainReceiptEventProofPacket,
    ChainReceiptEventProofPacketConstructorParams, ChainReceiptEventProofPacketTryNewReturn,
    CtJmtStateProofPacket, CtJmtStateProofPacketConstructorParams,
    CtJmtStateProofPacketTryNewReturn, RecoveredArchiveEnvelope,
    RecoveredArchiveEnvelopeConstructorParams, RecoveredArchiveEnvelopeTryNewReturn,
    ValidatedArchiveEntitlementTarget, ValidatedArchiveEnvelopeLookupKeyParams,
    VerifiedChainProofBundle, VerifiedChainProofBundleConstructorParams,
    VerifiedChainProofBundleTryNewReturn,
};
use super::interface_references_and_auth::SettlementReference;
use super::references_and_auth::{
    is_all_zero, validate_entitlement_for_chain, validate_principal_for_chain,
};

impl CtJmtStateProofPacket {
    /// Validates `Chain_PQ`-only `64`-byte target principal, inclusion/leaf consistency, and strict `< 4 KiB` (`< 4_096` B) combined `jmt_proof_bytes + ancestry_mmr_peak_bytes` size via `usize::checked_add` (`LC-06`).
    pub fn try_new(
        params: CtJmtStateProofPacketConstructorParams,
    ) -> CtJmtStateProofPacketTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        if !chain.requires_ct_jmt_and_receipt_proofs() {
            return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                actual_chain: chain,
            });
        }
        validate_principal_for_chain(ChainIdentifier::ChainPq, &params.target_principal_64b)?;
        match (params.is_inclusion, params.proved_leaf_value_64b.as_ref()) {
            (true, Some(leaf)) if !is_all_zero(leaf) => {}
            (false, None) => {}
            (true, _) | (false, Some(_)) => {
                return Err(ChainLedgerViewError::InvalidProofInclusionPayload);
            }
        }
        if params.ancestry_mmr_peak_bytes.len() > MAX_ANCESTRY_MMR_PEAK_BYTES {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_ANCESTRY_MMR_PEAK_BYTES,
                actual_items: params.ancestry_mmr_peak_bytes.len(),
            });
        }
        if params.jmt_proof_bytes.is_empty() {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_CT_PROOF_PACKET_BYTES,
                actual_items: 0,
            });
        }
        let total_proof_bytes = params
            .jmt_proof_bytes
            .len()
            .checked_add(params.ancestry_mmr_peak_bytes.len())
            .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        if total_proof_bytes >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES {
            return Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
                actual_bytes: total_proof_bytes,
                exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
            });
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            target_principal_64b: params.target_principal_64b,
            slot_key_64b: params.slot_key_64b,
            is_inclusion: params.is_inclusion,
            proved_leaf_value_64b: params.proved_leaf_value_64b,
            ancestry_mmr_peak_bytes: params.ancestry_mmr_peak_bytes,
            jmt_proof_bytes: params.jmt_proof_bytes,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `target_principal_64b`.
    #[must_use]
    pub const fn target_principal_64b(&self) -> &PrincipalId {
        &self.target_principal_64b
    }
    /// Borrows `slot_key_64b`.
    #[must_use]
    pub const fn slot_key_64b(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.slot_key_64b
    }
    /// Returns `is_inclusion`.
    #[must_use]
    pub const fn is_inclusion(&self) -> bool {
        self.is_inclusion
    }
    /// Borrows `proved_leaf_value_64b`.
    #[must_use]
    pub const fn proved_leaf_value_64b(&self) -> Option<&[u8; BYTES64_IDENTIFIER_BYTES]> {
        self.proved_leaf_value_64b.as_ref()
    }
    /// Borrows `ancestry_mmr_peak_bytes`.
    #[must_use]
    pub fn ancestry_mmr_peak_bytes(&self) -> &[u8] {
        &self.ancestry_mmr_peak_bytes
    }
    /// Borrows `jmt_proof_bytes`.
    #[must_use]
    pub fn jmt_proof_bytes(&self) -> &[u8] {
        &self.jmt_proof_bytes
    }
}

impl ChainReceiptEventProofPacket {
    /// Validates `Chain_PQ`-only `64`-byte emitting contract, non-zero `unsigned_txid_64b`, `1..=4` topics with non-zero primary topic, bounded event data, and `< 4 KiB` (`1..=4_095` B) `receipt_merkle_proof_bytes` (`LC-06`).
    pub fn try_new(
        params: ChainReceiptEventProofPacketConstructorParams,
    ) -> ChainReceiptEventProofPacketTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        if !chain.requires_ct_jmt_and_receipt_proofs() {
            return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                actual_chain: chain,
            });
        }
        validate_principal_for_chain(ChainIdentifier::ChainPq, &params.emitting_contract_64b)?;
        if is_all_zero(&params.unsigned_txid_64b) {
            return Err(ChainLedgerViewError::AllZeroUnsignedTxid);
        }
        if params.topics_64b.is_empty() || params.topics_64b.len() > MAX_RECEIPT_EVENT_TOPICS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_RECEIPT_EVENT_TOPICS,
                actual_items: params.topics_64b.len(),
            });
        }
        if is_all_zero(&params.topics_64b[0]) {
            return Err(ChainLedgerViewError::InvalidProofInclusionPayload);
        }
        if params.event_data.len() > MAX_RECEIPT_EVENT_DATA_BYTES {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 0,
                max_items: MAX_RECEIPT_EVENT_DATA_BYTES,
                actual_items: params.event_data.len(),
            });
        }
        if params.receipt_merkle_proof_bytes.is_empty() {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_CT_PROOF_PACKET_BYTES,
                actual_items: 0,
            });
        }
        if params.receipt_merkle_proof_bytes.len() >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES {
            return Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
                actual_bytes: params.receipt_merkle_proof_bytes.len(),
                exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
            });
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            unsigned_txid_64b: params.unsigned_txid_64b,
            tx_index: params.tx_index,
            log_index: params.log_index,
            emitting_contract_64b: params.emitting_contract_64b,
            topics_64b: params.topics_64b,
            event_data: params.event_data,
            receipt_merkle_proof_bytes: params.receipt_merkle_proof_bytes,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `unsigned_txid_64b`.
    #[must_use]
    pub const fn unsigned_txid_64b(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.unsigned_txid_64b
    }
    /// Returns `tx_index`.
    #[must_use]
    pub const fn tx_index(&self) -> u32 {
        self.tx_index
    }
    /// Returns `log_index`.
    #[must_use]
    pub const fn log_index(&self) -> u32 {
        self.log_index
    }
    /// Borrows `emitting_contract_64b`.
    #[must_use]
    pub const fn emitting_contract_64b(&self) -> &PrincipalId {
        &self.emitting_contract_64b
    }
    /// Borrows `topics_64b`.
    #[must_use]
    pub fn topics_64b(&self) -> &[[u8; BYTES64_IDENTIFIER_BYTES]] {
        &self.topics_64b
    }
    /// Borrows `event_data`.
    #[must_use]
    pub fn event_data(&self) -> &[u8] {
        &self.event_data
    }
    /// Borrows `receipt_merkle_proof_bytes`.
    #[must_use]
    pub fn receipt_merkle_proof_bytes(&self) -> &[u8] {
        &self.receipt_merkle_proof_bytes
    }
}

impl VerifiedChainProofBundle {
    /// Validates `Chain_PQ` reference, checked total packet count in `1..=256`, and single-reference equality across every bundled proof packet (`LC-06`).
    pub fn try_new(
        params: VerifiedChainProofBundleConstructorParams,
    ) -> VerifiedChainProofBundleTryNewReturn {
        let chain = params.settlement_reference.chain_identifier();
        if !chain.requires_ct_jmt_and_receipt_proofs() {
            return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                actual_chain: chain,
            });
        }
        let total = params
            .state_proofs
            .len()
            .checked_add(params.event_proofs.len())
            .ok_or(ChainLedgerViewError::ArithmeticOverflow)?;
        if total == 0 || total > MAX_AUTHORIZATION_BATCH_PAGE_ITEMS {
            return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                min_items: 1,
                max_items: MAX_AUTHORIZATION_BATCH_PAGE_ITEMS,
                actual_items: total,
            });
        }
        for sp in &params.state_proofs {
            if sp.settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::SettlementReferenceMismatch);
            }
        }
        for ep in &params.event_proofs {
            if ep.settlement_reference() != &params.settlement_reference {
                return Err(ChainLedgerViewError::SettlementReferenceMismatch);
            }
        }
        Ok(Self {
            settlement_reference: params.settlement_reference,
            state_proofs: params.state_proofs,
            event_proofs: params.event_proofs,
        })
    }

    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Borrows `state_proofs`.
    #[must_use]
    pub fn state_proofs(&self) -> &[CtJmtStateProofPacket] {
        &self.state_proofs
    }
    /// Borrows `event_proofs`.
    #[must_use]
    pub fn event_proofs(&self) -> &[ChainReceiptEventProofPacket] {
        &self.event_proofs
    }
}

impl ArchiveEnvelopeLookupKey {
    /// Validates chain principal and entitlement widths and `IntervalIndex` conformance (`LC-05`, `LC-06`).
    pub fn try_new(
        params: ArchiveEnvelopeLookupKeyConstructorParams,
    ) -> ArchiveEnvelopeLookupKeyTryNewReturn {
        validate_principal_for_chain(params.chain_identifier, &params.entitlement_contract)?;
        validate_entitlement_for_chain(params.chain_identifier, &params.entitlement_id)?;
        let _ = params
            .interval_index
            .decode_receipt(IntervalIndexReceiptParams {
                accepted_form: params.interval_index.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        Ok(Self {
            chain_identifier: params.chain_identifier,
            entitlement_contract: params.entitlement_contract,
            entitlement_id: params.entitlement_id,
            interval_index: params.interval_index,
        })
    }

    /// Constructs [`ArchiveEnvelopeLookupKey`] infallibly from a validated entitlement target with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedArchiveEnvelopeLookupKeyParams) -> Self {
        let interval_index = params.interval_index;
        match params.target {
            ValidatedArchiveEntitlementTarget::AttemptContext(ctx) => Self {
                chain_identifier: ctx.settlement_reference.chain_identifier(),
                entitlement_contract: ctx.entitlement_contract,
                entitlement_id: ctx.entitlement_id,
                interval_index,
            },
            ValidatedArchiveEntitlementTarget::EntitlementInterval(view) => Self {
                chain_identifier: view.settlement_reference.chain_identifier(),
                entitlement_contract: view.entitlement_contract,
                entitlement_id: view.entitlement_id,
                interval_index,
            },
            ValidatedArchiveEntitlementTarget::PaymentLock(lock) => Self {
                chain_identifier: lock.settlement_reference.chain_identifier(),
                entitlement_contract: lock.entitlement_contract,
                entitlement_id: lock.entitlement_id,
                interval_index,
            },
            ValidatedArchiveEntitlementTarget::TransitionTarget(tx) => Self {
                chain_identifier: tx.settlement_reference.chain_identifier(),
                entitlement_contract: tx.entitlement_contract,
                entitlement_id: tx.target_entitlement_id,
                interval_index,
            },
        }
    }

    /// Returns `chain_identifier`.
    #[must_use]
    pub const fn chain_identifier(&self) -> ChainIdentifier {
        self.chain_identifier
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
    /// Borrows `interval_index`.
    #[must_use]
    pub const fn interval_index(&self) -> &IntervalIndex {
        &self.interval_index
    }
}

impl RecoveredArchiveEnvelope {
    /// Validates `lookup_key`, `settlement_reference`, and `source_kind` chain parity, recipient-delivery-only `EnvelopeIdentifier`, `BS29` algebra rules, `EnvelopeProduct` receipt decoding, non-zero digest, and `< 4 KiB` `Chain_PQ`-only `tx_envelope_inclusion_proof_bytes` (`LC-05`, `LC-06`, `LC-11`, `BS29`).
    pub fn try_new(
        params: RecoveredArchiveEnvelopeConstructorParams,
    ) -> RecoveredArchiveEnvelopeTryNewReturn {
        let chain = params.lookup_key.chain_identifier();
        if params.settlement_reference.chain_identifier() != chain {
            return Err(ChainLedgerViewError::ChainIdentifierMismatch {
                expected: chain,
                actual: params.settlement_reference.chain_identifier(),
            });
        }
        if params.source_kind.chain_identifier() != chain {
            return Err(ChainLedgerViewError::ArchiveSourceChainMismatch {
                chain,
                source_kind: params.source_kind,
            });
        }
        let _ = params
            .parameter_set_digest
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: params.parameter_set_digest.form_descriptor(),
            })
            .map_err(ChainLedgerViewError::DeploymentIdentity)?;
        let role = params.envelope_member.channel_role();
        if role != EnvelopeChannelRole::RecipientDelivery {
            return Err(ChainLedgerViewError::NonRecipientEnvelopeChannel { channel_role: role });
        }
        if let Some(capability) = params.envelope_member.capability_choice()
            && !chain.admits_capability_choice(capability)
        {
            return Err(
                ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq { capability },
            );
        }
        let env_form = params.recovered_envelope.form_descriptor();
        if !params
            .envelope_member
            .accepted_envelope_forms()
            .contains(&env_form)
        {
            if let Some(&accepted_first) = params.envelope_member.accepted_envelope_forms().first()
            {
                let _ = params
                    .recovered_envelope
                    .decode_receipt(EnvelopeProductReceiptParams {
                        accepted_form: accepted_first,
                    })
                    .map_err(ChainLedgerViewError::EnvelopeForms)?;
            }
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        let env_view = params
            .recovered_envelope
            .decode_receipt(EnvelopeProductReceiptParams {
                accepted_form: env_form,
            })
            .map_err(ChainLedgerViewError::EnvelopeForms)?;
        let decoded_digest = match env_view {
            EnvelopeView::C12MpCat5AssetMlwe(v) | EnvelopeView::C12MpCat3AssetMlwe(v) => {
                v.parameter_set_digest
            }
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
            | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => v.parameter_set_digest,
            EnvelopeView::BonehBoyenBn254AssetElGamal(v)
            | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => v.parameter_set_digest,
            EnvelopeView::AlternativeDDualEntitlement(v) => v.parameter_set_digest,
            EnvelopeView::MlKem1024PairwiseSecretSync(_)
            | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => {
                return Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
                    channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
                });
            }
        };
        if decoded_digest != params.parameter_set_digest {
            return Err(ChainLedgerViewError::RecordFieldMismatch);
        }
        if is_all_zero(&params.recorded_envelope_digest) {
            return Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest);
        }
        if let Some(ref proof_bytes) = params.tx_envelope_inclusion_proof_bytes {
            if !chain.requires_ct_jmt_and_receipt_proofs() {
                return Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
                    actual_chain: chain,
                });
            }
            if proof_bytes.is_empty() {
                return Err(ChainLedgerViewError::CollectionCountOutOfBounds {
                    min_items: 1,
                    max_items: MAX_CT_PROOF_PACKET_BYTES,
                    actual_items: 0,
                });
            }
            if proof_bytes.len() >= CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES {
                return Err(ChainLedgerViewError::ProofPacketExceedsFourKibCeiling {
                    actual_bytes: proof_bytes.len(),
                    exclusive_ceiling_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
                });
            }
        }
        Ok(Self {
            lookup_key: params.lookup_key,
            settlement_reference: params.settlement_reference,
            source_kind: params.source_kind,
            bound_asset_root: params.bound_asset_root,
            parameter_set_digest: params.parameter_set_digest,
            envelope_member: params.envelope_member,
            recovered_envelope: params.recovered_envelope,
            recorded_envelope_digest: params.recorded_envelope_digest,
            tx_envelope_inclusion_proof_bytes: params.tx_envelope_inclusion_proof_bytes,
        })
    }

    /// Borrows `lookup_key`.
    #[must_use]
    pub const fn lookup_key(&self) -> &ArchiveEnvelopeLookupKey {
        &self.lookup_key
    }
    /// Borrows `settlement_reference`.
    #[must_use]
    pub const fn settlement_reference(&self) -> &SettlementReference {
        &self.settlement_reference
    }
    /// Returns `source_kind`.
    #[must_use]
    pub const fn source_kind(&self) -> ArchiveEnvelopeSourceKind {
        self.source_kind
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
    /// Returns `envelope_member`.
    #[must_use]
    pub const fn envelope_member(&self) -> EnvelopeIdentifier {
        self.envelope_member
    }
    /// Borrows `recovered_envelope`.
    #[must_use]
    pub const fn recovered_envelope(&self) -> &EnvelopeProduct {
        &self.recovered_envelope
    }
    /// Borrows `recorded_envelope_digest`.
    #[must_use]
    pub const fn recorded_envelope_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.recorded_envelope_digest
    }
    /// Borrows optional `tx_envelope_inclusion_proof_bytes`.
    #[must_use]
    pub fn tx_envelope_inclusion_proof_bytes(&self) -> Option<&[u8]> {
        self.tx_envelope_inclusion_proof_bytes.as_deref()
    }
}
