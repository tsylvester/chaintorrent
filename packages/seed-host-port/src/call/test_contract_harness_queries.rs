//! Policy-update, voluntary-eviction, custody-challenge, and archive-inspection handlers for [`super::test_contract_harness_support::ReferenceSeedHostHarness`].

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};

const BAO_U64LE_HEADER_BYTES: usize = 8;
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, LeafGeometryParams, MerkleCustodyChallengeAuditPacketView,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeView,
};
use protocol_products::swarm_locators::DecodeSwarmLocatorParams;

use crate::declaration::{
    ObjectSeedingDirective, SeedHostChallengeCustodyRequest, SeedHostCustodyAuditStatus,
    SeedHostCustodyState, SeedHostEvictVoluntaryRequest, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputSlot, SeedHostInspectArchiveRequest, SeedHostOperationKind,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputPayload, SeedHostPlanParams,
    SeedHostSettlementRequest, SeedHostUpdatePolicyRequest,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostSlotBoundary,
};

use super::interface::StoredHoldingKey;
use super::test_contract_harness_ops::{
    PreCommitFailure, PreparedStep, decode_verified_merkle_root,
};
use super::test_contract_harness_support::{
    ReferencePortState, compute_snapshot, encode_holding_record,
};

pub(super) fn execute_settlement(
    state: &mut ReferencePortState,
    _member_id: SeedHostIdentifier,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostSettlementRequest,
) -> Result<SeedHostOutput, PreCommitFailure> {
    let root = decode_verified_merkle_root(req.target_root()).map_err(|e| {
        PreCommitFailure::Boundary(
            Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
            e,
        )
    })?;
    let key = StoredHoldingKey {
        object_role: req.object_role(),
        root,
    };
    match req.operation() {
        SeedHostOperationKind::FinalizeCustody => {
            let Some(stored) = state.holdings.get_mut(&key) else {
                return Err(PreCommitFailure::Boundary(
                    None,
                    SeedHostBoundaryError::Declaration(
                        crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
                    ),
                ));
            };
            stored.custody_state = match stored.seeding_directive {
                ObjectSeedingDirective::Seed => SeedHostCustodyState::VerifiedSeeding,
                ObjectSeedingDirective::DoNotSeed => SeedHostCustodyState::VerifiedPaused,
            };
            stored.audit_status = Some(SeedHostCustodyAuditStatus::LocalOutboard);
            let cloned = stored.clone();
            let holding = encode_holding_record(
                &cloned,
                plan_params.merkle_codec_kind(),
                plan_params.swarm_codec_kind(),
                plan_params.emitted_locator_kind(),
            )
            .expect("valid finalized holding");
            let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
            Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
                payload: SeedHostOutputPayload::CustodyFinalized { holding },
                capacity_snapshot: snapshot,
            })
            .expect("valid CustodyFinalized output"))
        }
        SeedHostOperationKind::CompensateCustody => {
            let removed = state.holdings.remove(&key);
            let reclaimed_bytes = removed.map_or(0_u64, |h| h.total_byte_length);
            let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
            Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
                payload: SeedHostOutputPayload::CustodyCompensated {
                    object_role: req.object_role(),
                    compensated_root: req.target_root().clone(),
                    reclaimed_bytes,
                },
                capacity_snapshot: snapshot,
            })
            .expect("valid CustodyCompensated output"))
        }
        SeedHostOperationKind::PinCustody
        | SeedHostOperationKind::UpdateHoldingPolicy
        | SeedHostOperationKind::EvictVoluntary
        | SeedHostOperationKind::ChallengeCustody
        | SeedHostOperationKind::InspectArchive => Err(PreCommitFailure::Boundary(
            None,
            SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::InvalidSettlementOperation {
                    operation: req.operation(),
                },
            ),
        )),
    }
}

pub(super) fn prepare_update_policy(
    state: &ReferencePortState,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostUpdatePolicyRequest,
) -> Result<PreparedStep, PreCommitFailure> {
    let root = decode_verified_merkle_root(req.target_root()).map_err(|e| {
        PreCommitFailure::Boundary(
            Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
            e,
        )
    })?;
    if let Some(dep) = req.deployment_id() {
        let _ = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::DeploymentId)),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
    }
    if let Some(psd) = req.parameter_set_digest() {
        let _ = psd
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: psd.form_descriptor(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(
                        SeedHostInputSlot::ParameterSetDigest,
                    )),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
    }
    for loc in req.locators() {
        let _ = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Locator)),
                    SeedHostBoundaryError::SwarmLocators(e),
                )
            })?;
    }
    let key = StoredHoldingKey {
        object_role: req.object_role(),
        root,
    };
    let Some(existing) = state.holdings.get(&key) else {
        return Err(PreCommitFailure::Boundary(
            None,
            SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::ZeroDeduplicationIdentity,
            ),
        ));
    };
    let mut updated = existing.clone();
    updated.holding_kind = existing.holding_kind.merge_retention(req.holding_kind());
    updated.seeding_directive = req.seeding_directive();
    if !req.locators().is_empty() {
        updated.locators = req.locators().to_vec();
    }
    let is_provisional =
        plan_params.requested_finality() == Some(SeedHostFinalityMode::Compensable);
    if is_provisional {
        updated.custody_state = SeedHostCustodyState::Provisional;
        updated.audit_status = None;
    } else {
        updated.custody_state = match updated.seeding_directive {
            ObjectSeedingDirective::Seed => SeedHostCustodyState::VerifiedSeeding,
            ObjectSeedingDirective::DoNotSeed => SeedHostCustodyState::VerifiedPaused,
        };
        updated.audit_status = Some(SeedHostCustodyAuditStatus::LocalOutboard);
    }
    Ok(PreparedStep::PendingUpdate { key, updated })
}

pub(super) fn prepare_evict_voluntary(
    state: &ReferencePortState,
    _member_id: SeedHostIdentifier,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostEvictVoluntaryRequest,
) -> Result<PreparedStep, PreCommitFailure> {
    let mut keys_to_evict = Vec::new();
    let mut evicted_roots = Vec::new();
    let mut reclaimed_bytes = 0_u64;
    if let Some(target_prod) = req.target_root() {
        let target = decode_verified_merkle_root(target_prod).map_err(|e| {
            PreCommitFailure::Boundary(
                Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
                e,
            )
        })?;
        for (&holding_key, stored) in &state.holdings {
            if holding_key.root == target && stored.holding_kind == SeedHostHoldingKind::Voluntary {
                if let Some(filter_role) = plan_params.object_role()
                    && holding_key.object_role != filter_role
                {
                    continue;
                }
                keys_to_evict.push(holding_key);
                evicted_roots.push(target_prod.clone());
                reclaimed_bytes = reclaimed_bytes.saturating_add(stored.total_byte_length);
            }
        }
    } else {
        for (&holding_key, stored) in &state.holdings {
            if stored.holding_kind == SeedHostHoldingKind::Voluntary {
                if let Some(filter_role) = plan_params.object_role()
                    && holding_key.object_role != filter_role
                {
                    continue;
                }
                let rec = encode_holding_record(
                    stored,
                    plan_params.merkle_codec_kind(),
                    plan_params.swarm_codec_kind(),
                    plan_params.emitted_locator_kind(),
                )
                .expect("valid voluntary holding");
                keys_to_evict.push(holding_key);
                evicted_roots.push(rec.object_root().clone());
                reclaimed_bytes = reclaimed_bytes.saturating_add(stored.total_byte_length);
            }
        }
    }
    Ok(PreparedStep::PendingEvict {
        keys_to_evict,
        evicted_roots,
        reclaimed_bytes,
    })
}

pub(super) fn execute_challenge_custody(
    state: &ReferencePortState,
    member_id: SeedHostIdentifier,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostChallengeCustodyRequest,
) -> Result<SeedHostOutput, PreCommitFailure> {
    let root = decode_verified_merkle_root(req.target_root()).map_err(|e| {
        PreCommitFailure::Boundary(
            Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
            e,
        )
    })?;
    for loc in req.locators() {
        let _ = loc
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: loc.form(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::Locator)),
                    SeedHostBoundaryError::SwarmLocators(e),
                )
            })?;
    }
    let decoded_req = req
        .challenge_request()
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.challenge_request().form(),
            expected_request: None,
        })
        .map_err(|e| {
            PreCommitFailure::Boundary(
                Some(SeedHostSlotBoundary::Input(
                    SeedHostInputSlot::ChallengeRequest,
                )),
                SeedHostBoundaryError::MerkleCommitment(e),
            )
        })?;
    let MerkleCustodyChallengeView::Request(req_view) = decoded_req.view else {
        return Err(PreCommitFailure::Boundary(
            Some(SeedHostSlotBoundary::Input(
                SeedHostInputSlot::ChallengeRequest,
            )),
            SeedHostBoundaryError::Declaration(
                crate::declaration::SeedHostDeclarationError::ChallengeRequestSlotCarriesAuditPacketForm,
            ),
        ));
    };
    let Some(stored) = state.holdings.get(&StoredHoldingKey {
        object_role: req.object_role(),
        root,
    }) else {
        let detail = SeedHostCustodyChallengeFailureDetail::new(
            SeedHostCustodyChallengeFailureDetailParams {
                object_role: req.object_role(),
                target_root: root,
                challenge_shape: Some(SeedHostChallengePacketShape::Request {
                    codec_kind: plan_params.merkle_codec_kind(),
                }),
                challenged_leaf_index: Some(req_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                    observed_custody_state: None,
                },
            },
        );
        return Err(PreCommitFailure::DirectError(SeedHostError::new(
            SeedHostErrorParams {
                operation: Some(SeedHostOperationKind::ChallengeCustody),
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(member_id),
                    refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                        detail,
                    )),
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                },
            },
        )));
    };
    let scheme_id = stored.root.scheme_id();
    let leaf_count = scheme_id.total_leaf_count(stored.total_byte_length);
    if req_view.total_byte_length != stored.total_byte_length
        || req_view.challenged_leaf_index >= leaf_count
        || req_view.target_root != stored.root
    {
        let detail = SeedHostCustodyChallengeFailureDetail::new(
            SeedHostCustodyChallengeFailureDetailParams {
                object_role: req.object_role(),
                target_root: root,
                challenge_shape: Some(SeedHostChallengePacketShape::Request {
                    codec_kind: plan_params.merkle_codec_kind(),
                }),
                challenged_leaf_index: Some(req_view.challenged_leaf_index),
                failure_state:
                    SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                        observed_custody_state: Some(stored.custody_state),
                    },
            },
        );
        return Err(PreCommitFailure::DirectError(SeedHostError::new(
            SeedHostErrorParams {
                operation: Some(SeedHostOperationKind::ChallengeCustody),
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(member_id),
                    refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                        detail,
                    )),
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                },
            },
        )));
    }
    let expected_leaf_len = usize::try_from(req_view.expected_leaf_byte_length).unwrap_or(0);
    let leaf_offset = usize::try_from(req_view.challenged_leaf_index)
        .unwrap_or(0)
        .saturating_mul(scheme_id.leaf_byte_length());
    let leaf_bytes = stored
        .object_bytes
        .get(leaf_offset..leaf_offset.saturating_add(expected_leaf_len))
        .map_or_else(|| vec![0x42_u8; expected_leaf_len], <[u8]>::to_vec);
    let path_len = scheme_id
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length: stored.total_byte_length,
            leaf_index: req_view.challenged_leaf_index,
        })
        .unwrap_or(BAO_U64LE_HEADER_BYTES);
    let mut merkle_path_bytes = vec![0x55_u8; path_len];
    merkle_path_bytes[..BAO_U64LE_HEADER_BYTES]
        .copy_from_slice(&stored.total_byte_length.to_le_bytes());
    let audit_packet =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: MerkleCustodyChallengeForm::AuditPacket {
                scheme_id,
                codec_kind: plan_params.merkle_codec_kind(),
            },
            view: MerkleCustodyChallengeView::AuditPacket(MerkleCustodyChallengeAuditPacketView {
                scheme_id,
                challenge_nonce: req_view.challenge_nonce,
                target_root: stored.root,
                total_byte_length: stored.total_byte_length,
                challenged_leaf_index: req_view.challenged_leaf_index,
                leaf_bytes,
                merkle_path_bytes,
            }),
        })
        .expect("valid AuditPacket challenge product");
    let mut verified_stored = stored.clone();
    if verified_stored.audit_status.is_none() {
        verified_stored.custody_state = SeedHostCustodyState::VerifiedSeeding;
        verified_stored.audit_status = Some(SeedHostCustodyAuditStatus::LocalOutboard);
    }
    let holding = encode_holding_record(
        &verified_stored,
        plan_params.merkle_codec_kind(),
        plan_params.swarm_codec_kind(),
        plan_params.emitted_locator_kind(),
    )
    .expect("valid challenged holding");
    let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
    Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::CustodyChallengeVerified {
            holding,
            audit_packet,
        },
        capacity_snapshot: snapshot,
    })
    .expect("valid CustodyChallengeVerified output"))
}

pub(super) fn execute_inspect_archive(
    state: &ReferencePortState,
    plan_params: &SeedHostPlanParams,
    req: &SeedHostInspectArchiveRequest,
) -> Result<SeedHostOutput, PreCommitFailure> {
    let filter_root = match req.target_root() {
        Some(prod) => Some(decode_verified_merkle_root(prod).map_err(|e| {
            PreCommitFailure::Boundary(
                Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::TargetRoot)),
                e,
            )
        })?),
        None => None,
    };
    if let Some(dep) = req.deployment_id() {
        let _ = dep
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.form_descriptor(),
            })
            .map_err(|e| {
                PreCommitFailure::Boundary(
                    Some(SeedHostSlotBoundary::Input(SeedHostInputSlot::DeploymentId)),
                    SeedHostBoundaryError::DeploymentIdentity(e),
                )
            })?;
    }
    let mut holdings = Vec::new();
    for stored in state.holdings.values() {
        if !stored.custody_state.is_visible_in_archive() {
            continue;
        }
        if let Some(role) = req.object_role().or_else(|| plan_params.object_role())
            && stored.object_role != role
        {
            continue;
        }
        if let Some(root) = filter_root
            && stored.root != root
        {
            continue;
        }
        if let Some(dep) = req.deployment_id()
            && stored.deployment_id.as_ref() != Some(dep)
        {
            continue;
        }
        if let Some(hk) = req.holding_kind().or_else(|| plan_params.holding_kind())
            && stored.holding_kind != hk
        {
            continue;
        }
        holdings.push(
            encode_holding_record(
                stored,
                plan_params.merkle_codec_kind(),
                plan_params.swarm_codec_kind(),
                plan_params.emitted_locator_kind(),
            )
            .expect("valid visible archive holding"),
        );
    }
    let snapshot = compute_snapshot(state, plan_params).expect("valid snapshot");
    Ok(SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::ArchiveSnapshot { holdings },
        capacity_snapshot: snapshot,
    })
    .expect("valid ArchiveSnapshot output"))
}
