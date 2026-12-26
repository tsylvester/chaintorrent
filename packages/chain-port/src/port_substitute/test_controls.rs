//! Unit tests for [`super::ChainPortSubstitute`] stateful control methods (`configure_endpoint_posture`, `advance_tier_or_reorg`, `apply_entitlement_or_device_lifecycle`, and `upsert_ledger_records`).

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentViewOverrides, SignatureSchemeId, build_handshake_key_commitment,
    build_handshake_key_commitment_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::error::ValidServiceDeclarationFailure;
use crate::ledger_views::{
    AccountDeviceSignerEntryOverrides, AuthorizationDenialReason, AuthorizationEvaluationOutcome,
    AuthorizationItemEvaluationOverrides, ChainAccountStateViewOverrides, ChainIdentifier,
    ReferenceTierInspectionViewOverrides, SettlementReferenceOverrides,
    build_account_device_signer_entry, build_authorization_item_evaluation,
    build_chain_account_state_view, build_reference_tier_inspection_view,
    build_settlement_reference,
};

use super::{
    AdvanceTierOrReorgParams, AdvanceTierOrReorgPayload, ApplyLifecycleTransitionParams,
    ApplyLifecycleTransitionPayload, ChainPortSubstituteOverrides, ChainSubstituteActivePosture,
    ChainSubstituteEndpointHealth, ChainSubstituteError, ChainSubstituteTransferStage,
    ConfigureEndpointPostureParams, ConfigureEndpointPosturePayload, HardOrSettledTier,
    UpsertLedgerRecordsParams, UpsertLedgerRecordsPayloadOverrides, build_chain_port_substitute,
    build_chain_substitute_alias_key, build_upsert_ledger_records_payload,
};

/// Covers: XA-06@v3, BRANCH-CONFIGURE-POSTURE-REFUSAL, BRANCH-CONFIGURE-POSTURE-SUCCESS
/// Contract: configure_endpoint_posture refuses cross-chain targets or postures without mutating state and updates active_posture atomically on valid inputs.
/// Arrange: seeded Base ChainPortSubstitute, cross-chain expected_chain / PreFoldFault inputs, and valid TransportUnavailable posture.
/// Act: invoke configure_endpoint_posture with invalid then valid inputs.
/// Assert: invalid calls fail with ChainIdentityMismatch leaving endpoint_health() HealthyCanonical; valid call returns TransportUnavailable and mutates endpoint_health().
#[test]
fn configure_endpoint_posture_refuses_mismatches_and_updates_atomically() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let cross_posture = ChainSubstituteActivePosture::PreFoldFault {
        failure: ValidServiceDeclarationFailure::ChainIdMismatch {
            expected_chain: ChainIdentifier::ChainPq,
            observed_chain_id: Some(99),
        },
        attach_member_source: false,
    };

    // Act
    let err_chain_param = sub.configure_endpoint_posture(
        ConfigureEndpointPostureParams {
            expected_chain: ChainIdentifier::ChainPq,
        },
        ConfigureEndpointPosturePayload {
            posture: ChainSubstituteActivePosture::TransportUnavailable,
        },
    );
    let err_cross_posture = sub.configure_endpoint_posture(
        ConfigureEndpointPostureParams {
            expected_chain: ChainIdentifier::Base,
        },
        ConfigureEndpointPosturePayload {
            posture: cross_posture,
        },
    );
    let health_after_refusal = sub.endpoint_health();
    let ok = sub.configure_endpoint_posture(
        ConfigureEndpointPostureParams {
            expected_chain: ChainIdentifier::Base,
        },
        ConfigureEndpointPosturePayload {
            posture: ChainSubstituteActivePosture::TransportUnavailable,
        },
    );

    // Assert
    assert_eq!(
        err_chain_param,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        err_cross_posture,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        health_after_refusal,
        ChainSubstituteEndpointHealth::HealthyCanonical
    );
    assert_eq!(
        ok.expect("valid posture update succeeds").active_health,
        ChainSubstituteEndpointHealth::TransportUnavailable
    );
    assert_eq!(
        sub.endpoint_health(),
        ChainSubstituteEndpointHealth::TransportUnavailable
    );
} // configure_endpoint_posture_refuses_mismatches_and_updates_atomically

/// Covers: XA-06@v3, EC-08, BRANCH-ADVANCE-TIER-OR-REORG-BACKWARD-OR-FINALIZED-REFUSAL, BRANCH-ADVANCE-TIER-MONOTONIC-PROGRESSION, BRANCH-ADVANCE-PRE-HARD-REORG-AND-TRANSFER-ROLLBACK
/// Contract: advance_tier_or_reorg refuses backward progression and Hard/Settled reorgs, advances canonical heads monotonically, and supersedes pre-Hard references while rolling back ObservedPreHardStop transfers to RolledBackByPreHardReorg.
/// Arrange: seeded Base ChainPortSubstitute with an ObservedPreHardStop transfer pinned to the Soft head (height 1,024), a backward Soft head (1,020), a finalized Hard reorg attempt (1,014), a valid monotonic Soft advance (1,025), and a valid pre-Hard reorg superseding Soft (1,024) onto (1,026).
/// Act: call apply_entitlement_or_device_lifecycle (ObservePreHardOutboundTransfer) then advance_tier_or_reorg across refusal, monotonic advance, and pre-Hard reorg rollback cases.
/// Assert: backward and Hard reorg attempts fail with BackwardHeadProgressionRefused and FinalizedReferenceReorgForbidden; pre-Hard reorg rolls back the pinned transfer (count == 1) and records the reorg; monotonic advance returns zero rolled-back transfers.
#[test]
fn advance_tier_or_reorg_enforces_monotonicity_finality_and_pre_hard_rollback() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let payload_seed = super::build_chain_port_contract_payload(Default::default());
    let soft_head = payload_seed.active_reference;
    let hard_ref = payload_seed.hard_tier_transfer_reference;

    let denied_soft = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(payload_seed.attempt_context.clone()),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
            active_interval: None,
        }),
        ..Default::default()
    });
    let _ = sub
        .apply_entitlement_or_device_lifecycle(
            ApplyLifecycleTransitionParams {
                expected_chain: ChainIdentifier::Base,
            },
            ApplyLifecycleTransitionPayload::ObservePreHardOutboundTransfer {
                observed_at_reference: soft_head,
                denied_evaluation: Box::new(denied_soft),
                updated_batch_page: None,
                updated_entitlement_views: None,
            },
        )
        .expect("pre-Hard outbound transfer stop seeds cleanly");

    let backward_soft = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft_head.chain_id_number()),
        block_height: Some(soft_head.block_height() - 4),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() - 48),
        ..Default::default()
    });
    let backward_insp =
        build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
            is_priced: Some(false),
            declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
            read_reference: Some(backward_soft),
            observed_at_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() + 60),
            ..Default::default()
        });
    let hard_insp = build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
        is_priced: Some(false),
        declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
        read_reference: Some(hard_ref),
        hard_destruction_reference: Some(Some(hard_ref)),
        observed_at_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() + 60),
        ..Default::default()
    });
    let soft_insp = build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
        is_priced: Some(false),
        declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
        read_reference: Some(soft_head),
        observed_at_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() + 60),
        ..Default::default()
    });
    let repl_soft = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft_head.chain_id_number()),
        block_height: Some(soft_head.block_height() + 1),
        settlement_tier: Some(SettlementTierIdentifier::Soft),
        block_timestamp_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() + 12),
        ..Default::default()
    });
    let repl_insp = build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
        is_priced: Some(false),
        declared_minimum_tier: Some(SettlementTierIdentifier::Soft),
        read_reference: Some(repl_soft),
        observed_at_unix_seconds: Some(repl_soft.block_timestamp_unix_seconds() + 60),
        ..Default::default()
    });
    let included_advance = build_settlement_reference(SettlementReferenceOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        chain_id_number: Some(soft_head.chain_id_number()),
        block_height: Some(soft_head.block_height() + 4),
        settlement_tier: Some(SettlementTierIdentifier::Included),
        block_timestamp_unix_seconds: Some(soft_head.block_timestamp_unix_seconds() + 48),
        ..Default::default()
    });
    let included_insp =
        build_reference_tier_inspection_view(ReferenceTierInspectionViewOverrides {
            is_priced: Some(false),
            declared_minimum_tier: Some(SettlementTierIdentifier::Included),
            read_reference: Some(included_advance),
            observed_at_unix_seconds: Some(included_advance.block_timestamp_unix_seconds() + 60),
            ..Default::default()
        });

    // Act
    let err_backward = sub.advance_tier_or_reorg(
        AdvanceTierOrReorgParams {
            expected_chain: ChainIdentifier::Base,
        },
        AdvanceTierOrReorgPayload::AdvanceCanonicalHead {
            new_head: backward_soft,
            canonical_inspection: backward_insp,
        },
    );
    let err_hard_reorg = sub.advance_tier_or_reorg(
        AdvanceTierOrReorgParams {
            expected_chain: ChainIdentifier::Base,
        },
        AdvanceTierOrReorgPayload::SupersedePreHardReference {
            superseded_reference: hard_ref,
            superseded_inspection: hard_insp,
            replacement_head: None,
            replacement_inspection: None,
        },
    );
    let ok_reorg = sub.advance_tier_or_reorg(
        AdvanceTierOrReorgParams {
            expected_chain: ChainIdentifier::Base,
        },
        AdvanceTierOrReorgPayload::SupersedePreHardReference {
            superseded_reference: soft_head,
            superseded_inspection: soft_insp,
            replacement_head: Some(Box::new(repl_soft)),
            replacement_inspection: Some(Box::new(repl_insp)),
        },
    );
    let ok_advance = sub.advance_tier_or_reorg(
        AdvanceTierOrReorgParams {
            expected_chain: ChainIdentifier::Base,
        },
        AdvanceTierOrReorgPayload::AdvanceCanonicalHead {
            new_head: included_advance,
            canonical_inspection: included_insp,
        },
    );

    // Assert
    assert_eq!(
        err_backward,
        Err(ChainSubstituteError::BackwardHeadProgressionRefused {
            current_height: soft_head.block_height(),
            current_tier: SettlementTierIdentifier::Soft,
            proposed_height: backward_soft.block_height(),
            proposed_tier: SettlementTierIdentifier::Soft,
        })
    );
    assert_eq!(
        err_hard_reorg,
        Err(ChainSubstituteError::FinalizedReferenceReorgForbidden {
            finalized_tier: HardOrSettledTier::Hard,
            block_height: hard_ref.block_height(),
        })
    );
    let reorg_out = ok_reorg.expect("pre-Hard reorg succeeds");
    assert!(reorg_out.recorded_reorg);
    assert_eq!(reorg_out.active_tier_head, repl_soft);
    assert_eq!(reorg_out.rolled_back_transfer_count, 1);
    let adv_out = ok_advance.expect("monotonic canonical advance succeeds");
    assert!(!adv_out.recorded_reorg);
    assert_eq!(adv_out.active_tier_head, included_advance);
    assert_eq!(adv_out.rolled_back_transfer_count, 0);
} // advance_tier_or_reorg_enforces_monotonicity_finality_and_pre_hard_rollback

/// Covers: EC-08, BRANCH-LIFECYCLE-TRANSITION-REFUSAL, BRANCH-LIFECYCLE-PRE-HARD-STOP-HARD-DESTROY-AND-DEVICE-REVOKE
/// Contract: apply_entitlement_or_device_lifecycle refuses pre-Hard finalization, reverse transitions from FinalizedAtHardDestroy, and missing revoked signers, while cleanly executing ObservePreHardOutboundTransfer, FinalizeOutboundTransferAtHard, and RevokeAccountDeviceSigner.
/// Arrange: seeded Base ChainPortSubstitute, Soft/Hard references, valid Denied evaluations, and account states with active vs revoked device signers.
/// Act: test invalid FinalizeOutboundTransferAtHard at Soft, valid ObservePreHardOutboundTransfer -> FinalizeOutboundTransferAtHard -> refused reversal to ObservePreHardOutboundTransfer, invalid RevokeAccountDeviceSigner (active signer), and valid RevokeAccountDeviceSigner.
/// Assert: each invalid transition fails with its exact ChainSubstituteError variant; valid transitions report exact active_transfer_stage and revoked_handshake_key.
#[test]
fn lifecycle_transitions_enforce_ec08_irreversibility_and_device_revocation() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let payload_seed = super::build_chain_port_contract_payload(Default::default());
    let soft_ref = payload_seed.soft_tier_transfer_reference;
    let hard_ref = payload_seed.hard_tier_transfer_reference;

    let denied_soft = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(payload_seed.soft_tier_transfer_attempt.clone()),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::PrincipalNotCurrentHolder,
            active_interval: None,
        }),
        ..Default::default()
    });
    let denied_hard = build_authorization_item_evaluation(AuthorizationItemEvaluationOverrides {
        attempt_context: Some(payload_seed.hard_tier_transfer_attempt.clone()),
        outcome: Some(AuthorizationEvaluationOutcome::Denied {
            reason: AuthorizationDenialReason::StaleOrMismatchedInterval,
            active_interval: None,
        }),
        ..Default::default()
    });
    let revoked_key =
        build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(SignatureSchemeId::MlDsa87),
                    commitment: Some([0x7A_u8; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        });
    let active_control = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        has_control_branch_permission: Some(true),
        has_pq_rotation_authority: Some(true),
        revoked_at_unix_seconds: Some(None),
        ..Default::default()
    });
    let active_only_acct = build_chain_account_state_view(ChainAccountStateViewOverrides {
        settlement_reference: Some(soft_ref),
        account_principal: Some(payload_seed.account_principal.clone()),
        device_signers: Some(vec![active_control.clone()]),
        ..Default::default()
    });
    let revoked_signer = build_account_device_signer_entry(AccountDeviceSignerEntryOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        scheme_id: Some(SignatureSchemeId::MlDsa87),
        handshake_key_commitment: Some(revoked_key.clone()),
        has_control_branch_permission: Some(false),
        has_pq_rotation_authority: Some(false),
        admitted_at_unix_seconds: Some(soft_ref.block_timestamp_unix_seconds() - 100),
        revoked_at_unix_seconds: Some(Some(soft_ref.block_timestamp_unix_seconds() - 5)),
        ..Default::default()
    });
    let revoked_acct = build_chain_account_state_view(ChainAccountStateViewOverrides {
        settlement_reference: Some(soft_ref),
        account_principal: Some(payload_seed.account_principal.clone()),
        device_signers: Some(vec![active_control, revoked_signer]),
        ..Default::default()
    });

    // Act
    let err_premature_hard = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::FinalizeOutboundTransferAtHard {
            observed_at_reference: soft_ref,
            hard_destruction_reference: Box::new(hard_ref),
            updated_canonical_inspection: None,
            denied_evaluation: Box::new(denied_soft.clone()),
            updated_batch_page: None,
            updated_entitlement_views: None,
        },
    );
    let ok_pre_hard = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::ObservePreHardOutboundTransfer {
            observed_at_reference: soft_ref,
            denied_evaluation: Box::new(denied_soft.clone()),
            updated_batch_page: None,
            updated_entitlement_views: None,
        },
    );
    let ok_hard = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::FinalizeOutboundTransferAtHard {
            observed_at_reference: hard_ref,
            hard_destruction_reference: Box::new(hard_ref),
            updated_canonical_inspection: None,
            denied_evaluation: Box::new(denied_hard),
            updated_batch_page: None,
            updated_entitlement_views: None,
        },
    );
    let err_reverse = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::ObservePreHardOutboundTransfer {
            observed_at_reference: soft_ref,
            denied_evaluation: Box::new(denied_soft),
            updated_batch_page: None,
            updated_entitlement_views: None,
        },
    );
    let err_missing_revoked = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::RevokeAccountDeviceSigner {
            account_state: Box::new(active_only_acct),
            revoked_handshake_key: revoked_key.clone(),
            denied_evaluation: None,
        },
    );
    let ok_revoke = sub.apply_entitlement_or_device_lifecycle(
        ApplyLifecycleTransitionParams {
            expected_chain: ChainIdentifier::Base,
        },
        ApplyLifecycleTransitionPayload::RevokeAccountDeviceSigner {
            account_state: Box::new(revoked_acct),
            revoked_handshake_key: revoked_key.clone(),
            denied_evaluation: None,
        },
    );

    // Assert
    assert_eq!(
        err_premature_hard,
        Err(ChainSubstituteError::InvalidTransferStageProgression {
            from_stage: ChainSubstituteTransferStage::ActiveHolderAuthorized,
            attempted_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
            observed_tier: SettlementTierIdentifier::Soft,
        })
    );
    assert_eq!(
        ok_pre_hard
            .expect("pre-Hard stop succeeds")
            .active_transfer_stage,
        Some(ChainSubstituteTransferStage::ObservedPreHardStop)
    );
    assert_eq!(
        ok_hard
            .expect("Hard finalize succeeds")
            .active_transfer_stage,
        Some(ChainSubstituteTransferStage::FinalizedAtHardDestroy)
    );
    assert_eq!(
        err_reverse,
        Err(ChainSubstituteError::InvalidTransferStageProgression {
            from_stage: ChainSubstituteTransferStage::FinalizedAtHardDestroy,
            attempted_stage: ChainSubstituteTransferStage::ObservedPreHardStop,
            observed_tier: SettlementTierIdentifier::Soft,
        })
    );
    assert_eq!(
        err_missing_revoked,
        Err(ChainSubstituteError::RevokedDeviceMissingInAccountState)
    );
    let rev_out = ok_revoke.expect("device revocation succeeds");
    assert_eq!(rev_out.revoked_handshake_key, Some(revoked_key));
    assert!(rev_out.updated_record_count >= 1);
} // lifecycle_transitions_enforce_ec08_irreversibility_and_device_revocation

/// Covers: XA-06@v3, BRANCH-UPSERT-LEDGER-RECORDS-REFUSAL, BRANCH-UPSERT-LEDGER-RECORDS-SUCCESS
/// Contract: upsert_ledger_records refuses cross-chain records and dangling aliases without mutating state, and replaces or inserts chain-matched entries cleanly within capacity bounds.
/// Arrange: seeded Base ChainPortSubstitute, an unseeded-root alias payload, a cross-chain expected_chain call, and a valid replacement alias targeting the seeded asset root.
/// Act: invoke upsert_ledger_records on invalid then valid payloads.
/// Assert: invalid calls return ChainIdentityMismatch and UnseededAliasTargetRoot; valid call returns upserted_record_count == 1.
#[test]
fn upsert_ledger_records_refuses_invalid_batches_and_applies_valid_updates() {
    // Arrange
    let sub = build_chain_port_substitute(ChainPortSubstituteOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        ..Default::default()
    });
    let seed = super::build_chain_port_contract_payload(Default::default());
    let unseeded_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
        bytes: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let alias_v2 = build_chain_substitute_alias_key(super::ChainSubstituteAliasKeyOverrides {
        namespace: Some("crates.io".to_owned()),
        opaque_version_key: Some(b"v2.0.0".to_vec()),
    });

    // Act
    let err_chain = sub.upsert_ledger_records(
        UpsertLedgerRecordsParams {
            expected_chain: ChainIdentifier::ChainPq,
        },
        build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides::default()),
    );
    let err_dangling = sub.upsert_ledger_records(
        UpsertLedgerRecordsParams {
            expected_chain: ChainIdentifier::Base,
        },
        build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            aliases_to_root: Some(BTreeMap::from([(alias_v2.clone(), unseeded_root)])),
            ..Default::default()
        }),
    );
    let ok_upsert = sub.upsert_ledger_records(
        UpsertLedgerRecordsParams {
            expected_chain: ChainIdentifier::Base,
        },
        build_upsert_ledger_records_payload(UpsertLedgerRecordsPayloadOverrides {
            aliases_to_root: Some(BTreeMap::from([(alias_v2, seed.grant_asset_root)])),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        err_chain,
        Err(ChainSubstituteError::ChainIdentityMismatch {
            expected_chain: ChainIdentifier::Base,
            actual_chain: ChainIdentifier::ChainPq,
        })
    );
    assert_eq!(
        err_dangling,
        Err(ChainSubstituteError::UnseededAliasTargetRoot)
    );
    assert_eq!(
        ok_upsert
            .expect("valid alias upsert succeeds")
            .upserted_record_count,
        1
    );
} // upsert_ledger_records_refuses_invalid_batches_and_applies_valid_updates
