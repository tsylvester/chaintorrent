//! Unit tests for `EntitlementIntervalStateView`, `PaymentLockStateView`, `EntitlementTransitionRecordView`, `GrantRequestRecordView`, `GrantRequestBatchPageView`, `AccountDeviceSignerEntry`, `RegisteredEnvelopeKeyRecordView`, and `ChainAccountStateView` (`LC-01`, `LC-02`, `LC-05`, `LC-06`, `LC-08`–`LC-13`, `LC04`, `LC09`, `R11`, `R13`, `BS29`, `BS36`, `S43`, `X33`).

use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor,
    IntervalIndexViewOverrides, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, build_interval_index, build_interval_index_view,
    build_payment_asset_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    build_envelope_public_key_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};

use super::mock::{build_entitlement_for_chain, build_principal_for_chain};
use super::{
    AccountDeviceSignerEntry, AccountDeviceSignerEntryConstructorParamsOverrides,
    AccountDeviceSignerEntryOverrides, ChainAccountStateView,
    ChainAccountStateViewConstructorParamsOverrides, ChainIdentifier, ChainLedgerViewError,
    CtJmtStateProofPacketOverrides, EntitlementIntervalStateView,
    EntitlementIntervalStateViewConstructorParamsOverrides, EntitlementTransitionKind,
    EntitlementTransitionRecordView, EntitlementTransitionRecordViewConstructorParamsOverrides,
    GrantRequestBatchPageView, GrantRequestBatchPageViewConstructorParamsOverrides,
    GrantRequestRecordView, GrantRequestRecordViewConstructorParamsOverrides,
    GrantRequestRecordViewOverrides, GrantRequestStatus, PaymentLockStateView,
    PaymentLockStateViewConstructorParamsOverrides, PaymentLockStatus,
    RegisteredEnvelopeKeyRecordView, RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides,
    SettlementReferenceOverrides, build_account_device_signer_entry,
    build_account_device_signer_entry_constructor_params,
    build_chain_account_state_view_constructor_params, build_ct_jmt_state_proof_packet,
    build_entitlement_interval_state_view_constructor_params,
    build_entitlement_transition_record_view_constructor_params,
    build_grant_request_batch_page_view_constructor_params, build_grant_request_record_view,
    build_grant_request_record_view_constructor_params,
    build_payment_lock_state_view_constructor_params,
    build_registered_envelope_key_record_view_constructor_params, build_settlement_reference,
};

/// Covers: LC-01, LC-02, LC-05, LC-08, LC-09, LC-11, BS29, BS36, X33, BRANCH-ENTITLEMENT-INTERVAL-AND-TRANSITION-REFUSE-DELIVERY-REENTRANCY-OR-REPLAY-VIOLATION, BRANCH-ENTITLEMENT-INTERVAL-AND-TRANSITION-VALID
/// Contract: EntitlementIntervalStateView::try_new and EntitlementTransitionRecordView::try_new admit single-asset delivery-only transitions across Mint, HolderGrant, ResaleLock, and ReplacementSet while refusing enabled direct transfers, disabled post-final-state reentrancy guards, zero envelope digests, pairwise/classical-on-PQ keys or verifiers, checked_add(1) interval overflow or invalid progression, and wrong-width/zero unsigned_txid.
/// Arrange: valid Chain_PQ ResaleLock interval and Mint, HolderGrant, ResaleLock, and ReplacementSet transition parameters alongside direct-transfer-enabled, pairwise-key, reentrancy-disabled, zero-digest, u64::MAX interval-overflow, classical-verifier-on-PQ, wrong-width-txid, and zero-txid cases.
/// Act: invoke EntitlementIntervalStateView::try_new and EntitlementTransitionRecordView::try_new across valid and invalid inputs.
/// Assert: valid interval and transition views succeed while every violated LC-05/LC-11/BS29/X33 invariant fails with its exact ChainLedgerViewError.
#[test]
fn entitlement_interval_and_transition_enforce_delivery_reentrancy_envelope_and_txid_rules() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let valid_interval = build_entitlement_interval_state_view_constructor_params(
        EntitlementIntervalStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            last_transition_kind: Some(EntitlementTransitionKind::ResaleLock),
            ..EntitlementIntervalStateViewConstructorParamsOverrides::default()
        },
    );
    let direct_transfer_enabled = build_entitlement_interval_state_view_constructor_params(
        EntitlementIntervalStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            direct_transfer_and_approval_disabled: Some(false),
            ..EntitlementIntervalStateViewConstructorParamsOverrides::default()
        },
    );
    let pairwise_pk =
        build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: None,
        });
    let pairwise_interval = build_entitlement_interval_state_view_constructor_params(
        EntitlementIntervalStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            holder_envelope_public_key: Some(pairwise_pk),
            ..EntitlementIntervalStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_mint_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            transition_kind: Some(EntitlementTransitionKind::Mint),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let valid_resale_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            transition_kind: Some(EntitlementTransitionKind::ResaleLock),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let valid_grant_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            transition_kind: Some(EntitlementTransitionKind::HolderGrant),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let valid_replacement_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            transition_kind: Some(EntitlementTransitionKind::ReplacementSet),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let reentrancy_disabled = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            reentrancy_guard_post_final_state: Some(false),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let zero_env_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            recorded_envelope_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let max_interval = build_interval_index(IntervalIndexConstructorParamsOverrides {
        form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
        view: Some(build_interval_index_view(IntervalIndexViewOverrides {
            interval: Some(u64::MAX),
        })),
    });
    let overflow_tx = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            transition_kind: Some(EntitlementTransitionKind::ReplacementSet),
            previous_interval: Some(Some(max_interval)),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let classical_verifier_pq = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            verifier_form: Some(VerifierForm::SchnorrG2Direct),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let wrong_width_txid = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            unsigned_txid: Some(vec![0xAA_u8; 32]),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );
    let zero_txid = build_entitlement_transition_record_view_constructor_params(
        EntitlementTransitionRecordViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            unsigned_txid: Some(vec![0_u8; 64]),
            ..EntitlementTransitionRecordViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let int_res = EntitlementIntervalStateView::try_new(valid_interval);
    let mint_res = EntitlementTransitionRecordView::try_new(valid_mint_tx);
    let resale_res = EntitlementTransitionRecordView::try_new(valid_resale_tx);
    let grant_res = EntitlementTransitionRecordView::try_new(valid_grant_tx);
    let replacement_res = EntitlementTransitionRecordView::try_new(valid_replacement_tx);

    // Assert
    assert_eq!(
        int_res
            .as_ref()
            .map(EntitlementIntervalStateView::last_transition_kind),
        Ok(EntitlementTransitionKind::ResaleLock)
    );
    assert_eq!(
        mint_res
            .as_ref()
            .map(EntitlementTransitionRecordView::transition_kind),
        Ok(EntitlementTransitionKind::Mint)
    );
    assert_eq!(
        resale_res
            .as_ref()
            .map(EntitlementTransitionRecordView::transition_kind),
        Ok(EntitlementTransitionKind::ResaleLock)
    );
    assert_eq!(
        grant_res
            .as_ref()
            .map(EntitlementTransitionRecordView::transition_kind),
        Ok(EntitlementTransitionKind::HolderGrant)
    );
    assert_eq!(
        replacement_res
            .as_ref()
            .map(EntitlementTransitionRecordView::transition_kind),
        Ok(EntitlementTransitionKind::ReplacementSet)
    );
    assert_eq!(
        EntitlementIntervalStateView::try_new(direct_transfer_enabled),
        Err(ChainLedgerViewError::DirectTransferOrApprovalNotDisabled)
    );
    assert_eq!(
        EntitlementIntervalStateView::try_new(pairwise_interval),
        Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
            channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
        })
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(reentrancy_disabled),
        Err(ChainLedgerViewError::ReentrancyGuardNotPostFinalState)
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(zero_env_tx),
        Err(ChainLedgerViewError::MissingIntervalEnvelopeDigest)
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(overflow_tx),
        Err(ChainLedgerViewError::ArithmeticOverflow)
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(classical_verifier_pq),
        Err(
            ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                capability: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(wrong_width_txid),
        Err(ChainLedgerViewError::InvalidUnsignedTxidWidth {
            chain: ChainIdentifier::ChainPq,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        EntitlementTransitionRecordView::try_new(zero_txid),
        Err(ChainLedgerViewError::AllZeroUnsignedTxid)
    );
} // entitlement_interval_and_transition_enforce_delivery_reentrancy_envelope_and_txid_rules

/// Covers: LC-02, LC-05, LC-10, LC09, R11, R13, BRANCH-PAYMENT-LOCK-REFUSE-BOUNDS-OR-STATUS-MISMATCH, BRANCH-PAYMENT-LOCK-VALID
/// Contract: PaymentLockStateView::try_new admits bound secondary resale locks across ActiveEscrowed, ReleasedOnDelivery, RefundedAtExpiry, and AutoRefundedAtBFreeze while refusing identical seller/buyer, non-CAIP-19 Digest payment assets, non-positive expiry windows, and status-contradicting settlement timestamps.
/// Arrange: valid ActiveEscrowed, ReleasedOnDelivery, RefundedAtExpiry, and AutoRefundedAtBFreeze locks alongside same-counterparty, Digest PaymentAssetId, expires <= opened, and premature RefundedAtExpiry timestamp cases.
/// Act: invoke PaymentLockStateView::try_new across valid and invalid inputs.
/// Assert: valid locks succeed while invalid bounds or status timestamps fail with InvalidPaymentLockBounds.
#[test]
fn payment_lock_enforces_distinct_counterparties_caip19_asset_and_status_timestamps() {
    // Arrange
    let base_ref = build_settlement_reference(SettlementReferenceOverrides::default());
    let same_party = build_principal_for_chain(ChainIdentifier::Base, 0x33);
    let valid_active = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            lock_status: Some(PaymentLockStatus::ActiveEscrowed),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_released = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            lock_status: Some(PaymentLockStatus::ReleasedOnDelivery),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_refunded = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            lock_status: Some(PaymentLockStatus::RefundedAtExpiry),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_b_freeze_refunded = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            lock_status: Some(PaymentLockStatus::AutoRefundedAtBFreeze),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let same_counterparties = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            seller_principal: Some(same_party.clone()),
            buyer_principal: Some(same_party),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let digest_only_asset = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            payment_asset: Some(build_payment_asset_id(
                PaymentAssetIdConstructorParamsOverrides {
                    form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
                    view: None,
                },
            )),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let inverted_expiry = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            opened_at_unix_seconds: Some(2_000),
            expires_at_unix_seconds: Some(2_000),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );
    let premature_refund = build_payment_lock_state_view_constructor_params(
        PaymentLockStateViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            opened_at_unix_seconds: Some(1_000),
            expires_at_unix_seconds: Some(2_000),
            lock_status: Some(PaymentLockStatus::RefundedAtExpiry),
            settled_or_refunded_at_unix_seconds: Some(Some(1_999)),
            ..PaymentLockStateViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let active_res = PaymentLockStateView::try_new(valid_active);
    let released_res = PaymentLockStateView::try_new(valid_released);
    let refunded_res = PaymentLockStateView::try_new(valid_refunded);
    let b_freeze_res = PaymentLockStateView::try_new(valid_b_freeze_refunded);

    // Assert
    assert_eq!(
        active_res.as_ref().map(PaymentLockStateView::lock_status),
        Ok(PaymentLockStatus::ActiveEscrowed)
    );
    assert_eq!(
        released_res.as_ref().map(PaymentLockStateView::lock_status),
        Ok(PaymentLockStatus::ReleasedOnDelivery)
    );
    assert_eq!(
        refunded_res.as_ref().map(PaymentLockStateView::lock_status),
        Ok(PaymentLockStatus::RefundedAtExpiry)
    );
    assert_eq!(
        b_freeze_res.as_ref().map(PaymentLockStateView::lock_status),
        Ok(PaymentLockStatus::AutoRefundedAtBFreeze)
    );
    assert_eq!(
        PaymentLockStateView::try_new(same_counterparties),
        Err(ChainLedgerViewError::InvalidPaymentLockBounds)
    );
    assert_eq!(
        PaymentLockStateView::try_new(digest_only_asset),
        Err(ChainLedgerViewError::InvalidPaymentLockBounds)
    );
    assert_eq!(
        PaymentLockStateView::try_new(inverted_expiry),
        Err(ChainLedgerViewError::InvalidPaymentLockBounds)
    );
    assert_eq!(
        PaymentLockStateView::try_new(premature_refund),
        Err(ChainLedgerViewError::InvalidPaymentLockBounds)
    );
} // payment_lock_enforces_distinct_counterparties_caip19_asset_and_status_timestamps

/// Covers: LC-06, LC-12, BRANCH-GRANT-REQUEST-REFUSE-AUTHORITY-OR-PAGINATION-VIOLATION, BRANCH-GRANT-REQUEST-VALID
/// Contract: GrantRequestRecordView::try_new enforces confers_decryption_authority == false, nonzero opened_at, and status-aligned close/entitlement fields, and GrantRequestBatchPageView::try_new enforces 0..=256 bounds, unique (requester, asset) keys, checked pagination offsets, and Chain_PQ-only state_proof rules.
/// Arrange: valid FulfilledBySettledGrant request and Chain_PQ grant-request page alongside confers_decryption_authority == true, zero opened_at, mismatched OpenZeroAuthority with fulfilling_entitlement_id, duplicate page keys, and Base page carrying a state_proof.
/// Act: invoke GrantRequestRecordView::try_new and GrantRequestBatchPageView::try_new across valid and invalid inputs.
/// Assert: valid grant-request record and page succeed while authority, timestamp, state, duplicate, and Base-proof violations fail with exact ChainLedgerViewError variants.
#[test]
fn grant_request_records_and_pages_enforce_zero_authority_and_checked_pagination() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let base_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..SettlementReferenceOverrides::default()
    });
    let pq_requester = build_principal_for_chain(ChainIdentifier::ChainPq, 0x51);
    let valid_fulfilled = build_grant_request_record_view_constructor_params(
        GrantRequestRecordViewConstructorParamsOverrides {
            requester_principal: Some(pq_requester.clone()),
            status: Some(GrantRequestStatus::FulfilledBySettledGrant),
            ..GrantRequestRecordViewConstructorParamsOverrides::default()
        },
    );
    let authority_violation = build_grant_request_record_view_constructor_params(
        GrantRequestRecordViewConstructorParamsOverrides {
            confers_decryption_authority: Some(true),
            ..GrantRequestRecordViewConstructorParamsOverrides::default()
        },
    );
    let zero_opened = build_grant_request_record_view_constructor_params(
        GrantRequestRecordViewConstructorParamsOverrides {
            opened_at_unix_seconds: Some(0),
            ..GrantRequestRecordViewConstructorParamsOverrides::default()
        },
    );
    let open_with_entitlement = build_grant_request_record_view_constructor_params(
        GrantRequestRecordViewConstructorParamsOverrides {
            status: Some(GrantRequestStatus::OpenZeroAuthority),
            fulfilling_entitlement_id: Some(Some(build_entitlement_for_chain(
                ChainIdentifier::Base,
                0x52,
            ))),
            ..GrantRequestRecordViewConstructorParamsOverrides::default()
        },
    );
    let pq_req = build_grant_request_record_view(GrantRequestRecordViewOverrides {
        requester_principal: Some(pq_requester),
        ..GrantRequestRecordViewOverrides::default()
    });
    let pq_proof = build_ct_jmt_state_proof_packet(CtJmtStateProofPacketOverrides {
        settlement_reference: Some(pq_ref),
        ..CtJmtStateProofPacketOverrides::default()
    });
    let valid_page = build_grant_request_batch_page_view_constructor_params(
        GrantRequestBatchPageViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            page_offset: Some(0),
            total_matching_requests: Some(2),
            next_page_offset: Some(Some(1)),
            requests: Some(vec![pq_req.clone()]),
            state_proof: Some(Some(pq_proof.clone())),
        },
    );
    let dup_page = build_grant_request_batch_page_view_constructor_params(
        GrantRequestBatchPageViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            requests: Some(vec![pq_req.clone(), pq_req]),
            ..GrantRequestBatchPageViewConstructorParamsOverrides::default()
        },
    );
    let base_proof_page = build_grant_request_batch_page_view_constructor_params(
        GrantRequestBatchPageViewConstructorParamsOverrides {
            settlement_reference: Some(base_ref),
            state_proof: Some(Some(pq_proof)),
            ..GrantRequestBatchPageViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let rec_res = GrantRequestRecordView::try_new(valid_fulfilled);
    let page_res = GrantRequestBatchPageView::try_new(valid_page);

    // Assert
    assert_eq!(
        rec_res.as_ref().map(GrantRequestRecordView::status),
        Ok(GrantRequestStatus::FulfilledBySettledGrant)
    );
    assert_eq!(
        page_res
            .as_ref()
            .map(GrantRequestBatchPageView::next_page_offset),
        Ok(Some(1))
    );
    assert_eq!(
        GrantRequestRecordView::try_new(authority_violation),
        Err(ChainLedgerViewError::OpenGrantRequestCannotAuthorize)
    );
    assert_eq!(
        GrantRequestRecordView::try_new(zero_opened),
        Err(ChainLedgerViewError::ZeroTimestamp)
    );
    assert_eq!(
        GrantRequestRecordView::try_new(open_with_entitlement),
        Err(ChainLedgerViewError::InvalidGrantRequestState)
    );
    assert_eq!(
        GrantRequestBatchPageView::try_new(dup_page),
        Err(ChainLedgerViewError::DuplicateCollectionKey)
    );
    assert_eq!(
        GrantRequestBatchPageView::try_new(base_proof_page),
        Err(ChainLedgerViewError::ProofPacketRequiresChainPq {
            actual_chain: ChainIdentifier::Base,
        })
    );
} // grant_request_records_and_pages_enforce_zero_authority_and_checked_pagination

/// Covers: LC-01, LC-08, LC-13, LC04, LC09, BS29, S43, X33, BRANCH-ACCOUNT-AND-ENVELOPE-KEYS-REFUSE-ROTATION-POP-OR-PQ-SCHEME-VIOLATION, BRANCH-ACCOUNT-AND-ENVELOPE-KEYS-VALID
/// Contract: AccountDeviceSignerEntry::try_new, RegisteredEnvelopeKeyRecordView::try_new, and ChainAccountStateView::try_new enforce ML-DSA-87-only rotation authority, PoP-verified recipient-only envelope keys, Chain_PQ post-quantum signer/key rules, and >= 1 active control-branch signer.
/// Arrange: valid Chain_PQ account state, signer, and envelope-key records alongside Secp256k1 rotation-authority flag, Secp256k1 signer on Chain_PQ, PairwiseDevicePairing MlKem1024 envelope member, ElgamalBls12_381Arkworks on Chain_PQ, and an account whose only control-branch signer is revoked.
/// Act: invoke AccountDeviceSignerEntry::try_new, RegisteredEnvelopeKeyRecordView::try_new, and ChainAccountStateView::try_new across valid and invalid inputs.
/// Assert: valid Chain_PQ account, signer, and envelope-key records succeed while X33/LC-08/BS29/LC-13 violations fail with exact ChainLedgerViewError variants.
#[test]
fn account_signers_envelope_keys_and_account_state_enforce_mldsa87_rotation_pop_and_pq_rules() {
    // Arrange
    let pq_ref = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..SettlementReferenceOverrides::default()
    });
    let secp_key =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::Secp256k1),
                    commitment: Some([0x62_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let secp_rot_base = build_account_device_signer_entry_constructor_params(
        AccountDeviceSignerEntryConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            scheme_id: Some(SignatureSchemeId::Secp256k1),
            handshake_key_commitment: Some(secp_key.clone()),
            has_control_branch_permission: Some(true),
            has_pq_rotation_authority: Some(true),
            ..AccountDeviceSignerEntryConstructorParamsOverrides::default()
        },
    );
    let secp_on_pq = build_account_device_signer_entry_constructor_params(
        AccountDeviceSignerEntryConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            scheme_id: Some(SignatureSchemeId::Secp256k1),
            handshake_key_commitment: Some(secp_key),
            has_control_branch_permission: Some(false),
            has_pq_rotation_authority: Some(false),
            ..AccountDeviceSignerEntryConstructorParamsOverrides::default()
        },
    );
    let pairwise_env_key = build_registered_envelope_key_record_view_constructor_params(
        RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides {
            envelope_member: Some(EnvelopeIdentifier::MlKem1024),
            ..RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides::default()
        },
    );
    let classical_env_pq = build_registered_envelope_key_record_view_constructor_params(
        RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides {
            account_principal: Some(build_principal_for_chain(ChainIdentifier::ChainPq, 0x67)),
            envelope_member: Some(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
            ..RegisteredEnvelopeKeyRecordViewConstructorParamsOverrides::default()
        },
    );
    let revoked_signer = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        admitted_at_unix_seconds: Some(1_700_000_000),
        revoked_at_unix_seconds: Some(Some(1_700_000_060)),
        ..AccountDeviceSignerEntryOverrides::default()
    });
    let no_active_control = build_chain_account_state_view_constructor_params(
        ChainAccountStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            device_signers: Some(vec![revoked_signer]),
            ..ChainAccountStateViewConstructorParamsOverrides::default()
        },
    );
    let valid_pq_account = build_chain_account_state_view_constructor_params(
        ChainAccountStateViewConstructorParamsOverrides {
            settlement_reference: Some(pq_ref),
            ..ChainAccountStateViewConstructorParamsOverrides::default()
        },
    );

    // Act
    let account_res = ChainAccountStateView::try_new(valid_pq_account);

    // Assert
    assert_eq!(
        account_res
            .as_ref()
            .map(ChainAccountStateView::settlement_reference),
        Ok(&pq_ref)
    );
    assert_eq!(
        AccountDeviceSignerEntry::try_new(secp_rot_base),
        Err(ChainLedgerViewError::InvalidPqRotationAuthorityFlag {
            scheme_id: SignatureSchemeId::Secp256k1,
        })
    );
    assert_eq!(
        AccountDeviceSignerEntry::try_new(secp_on_pq),
        Err(ChainLedgerViewError::ClassicalSignerRefusedOnChainPq {
            scheme_id: SignatureSchemeId::Secp256k1,
        })
    );
    assert_eq!(
        RegisteredEnvelopeKeyRecordView::try_new(pairwise_env_key),
        Err(ChainLedgerViewError::NonRecipientEnvelopeChannel {
            channel_role: EnvelopeChannelRole::PairwiseDevicePairing,
        })
    );
    assert_eq!(
        RegisteredEnvelopeKeyRecordView::try_new(classical_env_pq),
        Err(
            ChainLedgerViewError::StandaloneClassicalCapabilityRefusedOnChainPq {
                capability: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
    assert_eq!(
        ChainAccountStateView::try_new(no_active_control),
        Err(ChainLedgerViewError::InvalidAccountSignerState)
    );
} // account_signers_envelope_keys_and_account_state_enforce_mldsa87_rotation_pop_and_pq_rules
