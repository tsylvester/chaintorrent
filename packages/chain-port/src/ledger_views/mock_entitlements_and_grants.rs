//! Reusable `test-support` builders for `EntitlementIntervalStateView`, `PaymentLockStateView`, `EntitlementTransitionRecordView`, `GrantRequestRecordView`, and `GrantRequestBatchPageView`.

#![allow(clippy::expect_used)]

use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexViewOverrides, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    PaymentAssetId, PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor,
    PrincipalId, PrincipalIdFormDescriptor, build_interval_index, build_interval_index_view,
    build_parameter_set_digest, build_payment_asset_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
};
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, IntentNonceConstructorParamsOverrides, build_intent_nonce,
};
use protocol_products::merkle_commitment::{
    MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use super::interface::{
    ChainIdentifier, EntitlementTransitionKind, GrantRequestStatus, PaymentLockStatus,
};
use super::interface_entitlements_and_accounts::{
    EntitlementIntervalStateView, EntitlementIntervalStateViewConstructorParams,
    EntitlementTransitionRecordView, EntitlementTransitionRecordViewConstructorParams,
    GrantRequestBatchPageView, GrantRequestBatchPageViewConstructorParams, GrantRequestRecordView,
    GrantRequestRecordViewConstructorParams, PaymentLockStateView,
    PaymentLockStateViewConstructorParams,
};
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::SettlementReference;
use super::mock::{
    DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS, SettlementReferenceOverrides,
    build_entitlement_for_chain, build_principal_for_chain, build_settlement_reference,
    declare_view_builder_from_params,
};

/// Builds valid [`EntitlementIntervalStateViewConstructorParams`].
#[must_use]
pub fn build_entitlement_interval_state_view_constructor_params(
    overrides: EntitlementIntervalStateViewConstructorParamsOverrides,
) -> EntitlementIntervalStateViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    let last_transition_kind = overrides
        .last_transition_kind
        .unwrap_or(EntitlementTransitionKind::Mint);
    let default_interval = match last_transition_kind {
        EntitlementTransitionKind::Mint | EntitlementTransitionKind::HolderGrant => {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(0),
                })),
            })
        }
        EntitlementTransitionKind::ResaleLock | EntitlementTransitionKind::ReplacementSet => {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                    interval: Some(1),
                })),
            })
        }
    };
    EntitlementIntervalStateViewConstructorParams {
        settlement_reference,
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x21)),
        entitlement_id: overrides
            .entitlement_id
            .unwrap_or_else(|| build_entitlement_for_chain(chain, 0x22)),
        bound_asset_root: overrides
            .bound_asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x23)),
        active_interval: overrides.active_interval.unwrap_or(default_interval),
        holder_envelope_public_key: overrides.holder_envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        recorded_envelope_digest: overrides
            .recorded_envelope_digest
            .unwrap_or([0x93_u8; BYTES64_IDENTIFIER_BYTES]),
        last_transition_kind,
        direct_transfer_and_approval_disabled: overrides
            .direct_transfer_and_approval_disabled
            .unwrap_or(true),
        valid_until_unix_seconds: overrides.valid_until_unix_seconds.unwrap_or(None),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    EntitlementIntervalStateView,
    EntitlementIntervalStateViewOverrides,
    build_entitlement_interval_state_view,
    EntitlementIntervalStateViewConstructorParamsOverrides,
    build_entitlement_interval_state_view_constructor_params,
    "built EntitlementIntervalStateViewConstructorParams satisfy LC-11 interval invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `entitlement_id`.
        entitlement_id: EntitlementId,
        /// Optional replacement `bound_asset_root`.
        bound_asset_root: MerkleRoot,
        /// Optional replacement `parameter_set_digest`.
        parameter_set_digest: ParameterSetDigest,
        /// Optional replacement `holder_principal`.
        holder_principal: PrincipalId,
        /// Optional replacement `active_interval`.
        active_interval: IntervalIndex,
        /// Optional replacement `holder_envelope_public_key`.
        holder_envelope_public_key: EnvelopePublicKeyProduct,
        /// Optional replacement `recorded_envelope_digest`.
        recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `last_transition_kind`.
        last_transition_kind: EntitlementTransitionKind,
        /// Optional replacement `direct_transfer_and_approval_disabled`.
        direct_transfer_and_approval_disabled: bool,
        /// Optional replacement `valid_until_unix_seconds`.
        valid_until_unix_seconds: Option<u64>,
    }
);

/// Builds valid [`PaymentLockStateViewConstructorParams`].
#[must_use]
pub fn build_payment_lock_state_view_constructor_params(
    overrides: PaymentLockStateViewConstructorParamsOverrides,
) -> PaymentLockStateViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    let opened_at_unix_seconds = overrides
        .opened_at_unix_seconds
        .unwrap_or(DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS);
    let expires_at_unix_seconds = overrides
        .expires_at_unix_seconds
        .unwrap_or_else(|| opened_at_unix_seconds.saturating_add(3_600));
    let lock_status = overrides
        .lock_status
        .unwrap_or(PaymentLockStatus::ActiveEscrowed);
    let default_settled = match lock_status {
        PaymentLockStatus::ActiveEscrowed => None,
        PaymentLockStatus::ReleasedOnDelivery | PaymentLockStatus::AutoRefundedAtBFreeze => {
            Some(opened_at_unix_seconds.saturating_add(120))
        }
        PaymentLockStatus::RefundedAtExpiry => Some(expires_at_unix_seconds),
    };
    PaymentLockStateViewConstructorParams {
        settlement_reference,
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x31)),
        entitlement_id: overrides
            .entitlement_id
            .unwrap_or_else(|| build_entitlement_for_chain(chain, 0x32)),
        bound_asset_root: overrides
            .bound_asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        seller_principal: overrides
            .seller_principal
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x33)),
        buyer_principal: overrides
            .buyer_principal
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x34)),
        price_atomic: overrides.price_atomic.unwrap_or(1_000_000),
        payment_asset: overrides.payment_asset.unwrap_or_else(|| {
            build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
                form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
                view: None,
            })
        }),
        payment_adapter_contract: overrides
            .payment_adapter_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x35)),
        opened_at_unix_seconds,
        expires_at_unix_seconds,
        lock_status,
        settled_or_refunded_at_unix_seconds: overrides
            .settled_or_refunded_at_unix_seconds
            .unwrap_or(default_settled),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    PaymentLockStateView,
    PaymentLockStateViewOverrides,
    build_payment_lock_state_view,
    PaymentLockStateViewConstructorParamsOverrides,
    build_payment_lock_state_view_constructor_params,
    "built PaymentLockStateViewConstructorParams satisfy payment-lock invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `entitlement_id`.
        entitlement_id: EntitlementId,
        /// Optional replacement `bound_asset_root`.
        bound_asset_root: MerkleRoot,
        /// Optional replacement `seller_principal`.
        seller_principal: PrincipalId,
        /// Optional replacement `buyer_principal`.
        buyer_principal: PrincipalId,
        /// Optional replacement `price_atomic`.
        price_atomic: u128,
        /// Optional replacement `payment_asset`.
        payment_asset: PaymentAssetId,
        /// Optional replacement `payment_adapter_contract`.
        payment_adapter_contract: PrincipalId,
        /// Optional replacement `opened_at_unix_seconds`.
        opened_at_unix_seconds: u64,
        /// Optional replacement `expires_at_unix_seconds`.
        expires_at_unix_seconds: u64,
        /// Optional replacement `lock_status`.
        lock_status: PaymentLockStatus,
        /// Optional replacement `settled_or_refunded_at_unix_seconds`.
        settled_or_refunded_at_unix_seconds: Option<u64>,
    }
);

/// Builds valid [`EntitlementTransitionRecordViewConstructorParams`].
#[must_use]
pub fn build_entitlement_transition_record_view_constructor_params(
    overrides: EntitlementTransitionRecordViewConstructorParamsOverrides,
) -> EntitlementTransitionRecordViewConstructorParams {
    let settlement_reference = overrides
        .settlement_reference
        .unwrap_or_else(|| build_settlement_reference(SettlementReferenceOverrides::default()));
    let chain = settlement_reference.chain_identifier();
    let transition_kind = overrides
        .transition_kind
        .unwrap_or(EntitlementTransitionKind::Mint);
    let source_entitlement_id = overrides
        .source_entitlement_id
        .unwrap_or_else(|| build_entitlement_for_chain(chain, 0x41));
    let target_entitlement_id = overrides.target_entitlement_id.unwrap_or_else(|| {
        if transition_kind == EntitlementTransitionKind::HolderGrant {
            build_entitlement_for_chain(chain, 0x42)
        } else {
            source_entitlement_id.clone()
        }
    });
    let new_holder = overrides
        .new_holder
        .unwrap_or_else(|| build_principal_for_chain(chain, 0x43));
    let zero_int = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(0),
        })),
    });
    let one_int = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(1),
        })),
    });
    let (def_prev_int, def_new_int, def_prev_holder) = match transition_kind {
        EntitlementTransitionKind::Mint => (None, zero_int, None),
        EntitlementTransitionKind::HolderGrant => (
            Some(zero_int.clone()),
            zero_int,
            Some(build_principal_for_chain(chain, 0x44)),
        ),
        EntitlementTransitionKind::ResaleLock => (
            Some(zero_int),
            one_int,
            Some(build_principal_for_chain(chain, 0x44)),
        ),
        EntitlementTransitionKind::ReplacementSet => {
            (Some(zero_int), one_int, Some(new_holder.clone()))
        }
    };
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB);
    let statement_version = overrides
        .statement_version
        .unwrap_or_else(|| verifier_form.statement_version());
    EntitlementTransitionRecordViewConstructorParams {
        settlement_reference,
        transition_kind,
        entitlement_contract: overrides
            .entitlement_contract
            .unwrap_or_else(|| build_principal_for_chain(chain, 0x45)),
        bound_asset_root: overrides
            .bound_asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        source_entitlement_id,
        target_entitlement_id,
        previous_interval: overrides.previous_interval.unwrap_or(def_prev_int),
        new_interval: overrides.new_interval.unwrap_or(def_new_int),
        previous_holder: overrides.previous_holder.unwrap_or(def_prev_holder),
        new_holder,
        explicit_intent_nonce: overrides.explicit_intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        statement_version,
        verifier_form,
        recorded_envelope_digest: overrides
            .recorded_envelope_digest
            .unwrap_or([0x94_u8; BYTES64_IDENTIFIER_BYTES]),
        reentrancy_guard_post_final_state: overrides
            .reentrancy_guard_post_final_state
            .unwrap_or(true),
        unsigned_txid: overrides
            .unsigned_txid
            .unwrap_or_else(|| vec![0xA1_u8; chain.block_and_tx_hash_byte_width()]),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    EntitlementTransitionRecordView,
    EntitlementTransitionRecordViewOverrides,
    build_entitlement_transition_record_view,
    EntitlementTransitionRecordViewConstructorParamsOverrides,
    build_entitlement_transition_record_view_constructor_params,
    "built EntitlementTransitionRecordViewConstructorParams satisfy LC-05/LC-11/X33 transition invariants",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `transition_kind`.
        transition_kind: EntitlementTransitionKind,
        /// Optional replacement `entitlement_contract`.
        entitlement_contract: PrincipalId,
        /// Optional replacement `bound_asset_root`.
        bound_asset_root: MerkleRoot,
        /// Optional replacement `parameter_set_digest`.
        parameter_set_digest: ParameterSetDigest,
        /// Optional replacement `source_entitlement_id`.
        source_entitlement_id: EntitlementId,
        /// Optional replacement `target_entitlement_id`.
        target_entitlement_id: EntitlementId,
        /// Optional replacement `previous_interval`.
        previous_interval: Option<IntervalIndex>,
        /// Optional replacement `new_interval`.
        new_interval: IntervalIndex,
        /// Optional replacement `previous_holder`.
        previous_holder: Option<PrincipalId>,
        /// Optional replacement `new_holder`.
        new_holder: PrincipalId,
        /// Optional replacement `explicit_intent_nonce`.
        explicit_intent_nonce: IntentNonce,
        /// Optional replacement `statement_version`.
        statement_version: DeliveryStatementVersion,
        /// Optional replacement `verifier_form`.
        verifier_form: VerifierForm,
        /// Optional replacement `recorded_envelope_digest`.
        recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Optional replacement `reentrancy_guard_post_final_state`.
        reentrancy_guard_post_final_state: bool,
        /// Optional replacement `unsigned_txid`.
        unsigned_txid: Vec<u8>,
    }
);

/// Builds valid [`GrantRequestRecordViewConstructorParams`].
#[must_use]
pub fn build_grant_request_record_view_constructor_params(
    overrides: GrantRequestRecordViewConstructorParamsOverrides,
) -> GrantRequestRecordViewConstructorParams {
    let requester_principal = overrides
        .requester_principal
        .unwrap_or_else(|| build_principal_for_chain(ChainIdentifier::Base, 0x51));
    let chain = match requester_principal.form_descriptor() {
        PrincipalIdFormDescriptor::EvmBytes20 => ChainIdentifier::Base,
        PrincipalIdFormDescriptor::ProtocolBytes64 => ChainIdentifier::ChainPq,
    };
    let status = overrides
        .status
        .unwrap_or(GrantRequestStatus::OpenZeroAuthority);
    let opened_at_unix_seconds = overrides
        .opened_at_unix_seconds
        .unwrap_or(DEFAULT_BLOCK_TIMESTAMP_UNIX_SECONDS);
    let (def_closed, def_ent) = match status {
        GrantRequestStatus::OpenZeroAuthority => (None, None),
        GrantRequestStatus::FulfilledBySettledGrant => (
            Some(opened_at_unix_seconds.saturating_add(60)),
            Some(build_entitlement_for_chain(chain, 0x52)),
        ),
        GrantRequestStatus::WithdrawnByRequester => {
            (Some(opened_at_unix_seconds.saturating_add(60)), None)
        }
    };
    GrantRequestRecordViewConstructorParams {
        requester_principal,
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        status,
        opened_at_unix_seconds,
        closed_at_unix_seconds: overrides.closed_at_unix_seconds.unwrap_or(def_closed),
        fulfilling_entitlement_id: overrides.fulfilling_entitlement_id.unwrap_or(def_ent),
        confers_decryption_authority: overrides.confers_decryption_authority.unwrap_or(false),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    GrantRequestRecordView,
    GrantRequestRecordViewOverrides,
    build_grant_request_record_view,
    GrantRequestRecordViewConstructorParamsOverrides,
    build_grant_request_record_view_constructor_params,
    "built GrantRequestRecordViewConstructorParams satisfy LC-12 zero-authority invariants",
    {
        /// Optional replacement `requester_principal`.
        requester_principal: PrincipalId,
        /// Optional replacement `asset_root`.
        asset_root: MerkleRoot,
        /// Optional replacement `status`.
        status: GrantRequestStatus,
        /// Optional replacement `opened_at_unix_seconds`.
        opened_at_unix_seconds: u64,
        /// Optional replacement `closed_at_unix_seconds`.
        closed_at_unix_seconds: Option<u64>,
        /// Optional replacement `fulfilling_entitlement_id`.
        fulfilling_entitlement_id: Option<EntitlementId>,
        /// Optional replacement `confers_decryption_authority`.
        confers_decryption_authority: bool,
    }
);

/// Builds valid [`GrantRequestBatchPageViewConstructorParams`].
#[must_use]
pub fn build_grant_request_batch_page_view_constructor_params(
    overrides: GrantRequestBatchPageViewConstructorParamsOverrides,
) -> GrantRequestBatchPageViewConstructorParams {
    let settlement_reference = match (
        overrides.settlement_reference,
        overrides.state_proof.as_ref().and_then(Option::as_ref),
    ) {
        (Some(explicit_ref), _) => explicit_ref,
        (None, Some(proof)) => *proof.settlement_reference(),
        (None, None) => build_settlement_reference(SettlementReferenceOverrides::default()),
    };
    let chain = settlement_reference.chain_identifier();
    let requests = overrides.requests.unwrap_or_else(|| {
        vec![build_grant_request_record_view(
            GrantRequestRecordViewOverrides {
                requester_principal: Some(build_principal_for_chain(chain, 0x53)),
                ..GrantRequestRecordViewOverrides::default()
            },
        )]
    });
    let page_offset = overrides.page_offset.unwrap_or(0);
    let len_u32 = u32::try_from(requests.len()).unwrap_or(0);
    let end_offset = page_offset.saturating_add(len_u32);
    let total_matching_requests = overrides.total_matching_requests.unwrap_or(end_offset);
    let default_next = if !requests.is_empty() && end_offset < total_matching_requests {
        Some(end_offset)
    } else {
        None
    };
    GrantRequestBatchPageViewConstructorParams {
        settlement_reference,
        page_offset,
        total_matching_requests,
        next_page_offset: overrides.next_page_offset.unwrap_or(default_next),
        requests,
        state_proof: overrides.state_proof.unwrap_or(None),
    }
}

declare_view_builder_from_params!(
    with_params_overrides
    GrantRequestBatchPageView,
    GrantRequestBatchPageViewOverrides,
    build_grant_request_batch_page_view,
    GrantRequestBatchPageViewConstructorParamsOverrides,
    build_grant_request_batch_page_view_constructor_params,
    "built GrantRequestBatchPageViewConstructorParams satisfy grant-request pagination bounds",
    {
        /// Optional replacement `settlement_reference`.
        settlement_reference: SettlementReference,
        /// Optional replacement `page_offset`.
        page_offset: u32,
        /// Optional replacement `total_matching_requests`.
        total_matching_requests: u32,
        /// Optional replacement `next_page_offset`.
        next_page_offset: Option<u32>,
        /// Optional replacement `requests`.
        requests: Vec<GrantRequestRecordView>,
        /// Optional replacement `state_proof`.
        state_proof: Option<CtJmtStateProofPacket>,
    }
);
