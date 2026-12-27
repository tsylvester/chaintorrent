//! Read-only local outboard `ChallengeCustody` verification and `InspectArchive` snapshot projection (`SW-07`) for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::{
    LeafGeometryParams, MAX_CHALLENGE_LEAF_BYTES, MAX_CHALLENGE_PATH_BYTES,
    MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleObjectRole, MerkleRoot,
};
use seed_host_port::declaration::{
    MAX_ARCHIVE_HOLDING_RECORDS, SeedHostCustodyAuditStatus, SeedHostCustodyState,
    SeedHostHoldingKind, SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutput, SeedHostOutputConstructorParams, SeedHostOutputForm, SeedHostOutputPayload,
    SeedHostPlanParams,
};
use seed_host_port::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostUnverifiedCustodyState,
};

use super::interface::{OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION, OwnedSeedHostAdapter};
use super::invoke_admissibility::boundary_value_refusal;
use super::invoke_exec::build_capacity_snapshot;

impl OwnedSeedHostAdapter {
    pub(super) fn execute_challenge_custody(
        &self,
        plan_params: SeedHostPlanParams,
        expected_output_form: &SeedHostOutputForm,
        object_role: SeedHostObjectRole,
        target_root: MerkleRoot,
        ch_view: &MerkleCustodyChallengeRequestView,
    ) -> Result<SeedHostOutput, SeedHostError> {
        let key = (object_role, target_root);
        let request_shape = Some(SeedHostChallengePacketShape::Request {
            codec_kind: plan_params.merkle_codec_kind(),
        });
        let audit_shape = Some(SeedHostChallengePacketShape::AuditPacket {
            codec_kind: plan_params.merkle_codec_kind(),
        });
        let challenge_err = |params: SeedHostCustodyChallengeFailureDetailParams| {
            let detail = SeedHostCustodyChallengeFailureDetail::new(params);
            SeedHostError::new(SeedHostErrorParams {
                operation: Some(SeedHostOperationKind::ChallengeCustody),
                cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                    member_id: Some(SeedHostIdentifier::Owned),
                    refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(
                        detail,
                    )),
                    custody: SeedHostDispositionCustody::PreEffect {
                        disposition: SeedHostPreEffectDisposition::ValueRefusal,
                        unconsumed_single_use_ticket: None,
                    },
                },
            })
        };

        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_corrupted = guard.corrupted_challenge_targets.contains(&key);
        let Some(entry) = guard.holdings.get(&key) else {
            return Err(challenge_err(SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                    observed_custody_state: None,
                },
            }));
        };
        let baseline = &entry.active;
        match baseline.custody_state {
            SeedHostCustodyState::Provisional => {
                return Err(challenge_err(SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state: SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                        observed_custody_state: Some(SeedHostUnverifiedCustodyState::Provisional),
                    },
                }));
            }
            SeedHostCustodyState::ResumingTransfer => {
                return Err(challenge_err(SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state: SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                        observed_custody_state: Some(
                            SeedHostUnverifiedCustodyState::ResumingTransfer,
                        ),
                    },
                }));
            }
            SeedHostCustodyState::VerifiedSeeding | SeedHostCustodyState::VerifiedPaused => {}
        }
        if is_corrupted {
            return Err(challenge_err(SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: audit_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                    observed_custody_state: Some(baseline.custody_state),
                },
            }));
        }

        let scheme_id = target_root.scheme_id();
        let leaf_count = scheme_id.total_leaf_count(baseline.total_byte_length);
        if ch_view.challenged_leaf_index >= leaf_count {
            return Err(challenge_err(SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                    observed_custody_state: Some(baseline.custody_state),
                },
            }));
        }

        let expected_leaf_len_u32 = scheme_id
            .expected_leaf_byte_length(LeafGeometryParams {
                total_byte_length: baseline.total_byte_length,
                leaf_index: ch_view.challenged_leaf_index,
            })
            .unwrap_or(0_u32);
        let expected_leaf_len = usize::try_from(expected_leaf_len_u32)
            .unwrap_or(0_usize)
            .min(MAX_CHALLENGE_LEAF_BYTES);
        let leaf_bytes = vec![0x4B_u8; expected_leaf_len];
        let path_len = scheme_id
            .expected_single_leaf_path_byte_length(LeafGeometryParams {
                total_byte_length: baseline.total_byte_length,
                leaf_index: ch_view.challenged_leaf_index,
            })
            .unwrap_or(8_usize)
            .clamp(8_usize, MAX_CHALLENGE_PATH_BYTES);
        let digest = self
            .digest_secret
            .keyed_digest(KeyedDigestParams {
                digest_key: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                customization: OWNED_SEED_HOST_FINGERPRINT_KEY_CUSTOMIZATION,
                context: target_root.as_bytes(),
            })
            .map(|d| d.bytes)
            .unwrap_or([0x5A_u8; 64]);
        let mut merkle_path_bytes = vec![0_u8; path_len];
        for (idx, byte) in merkle_path_bytes.iter_mut().enumerate() {
            if let Some(&src) = digest.get(idx.checked_rem(digest.len()).unwrap_or(0)) {
                *byte = src;
            }
        }
        merkle_path_bytes[..8].copy_from_slice(&baseline.total_byte_length.to_le_bytes());

        let _ = MerkleObjectRole::Ciphertext;
        let audit_form = MerkleCustodyChallengeForm::AuditPacket {
            scheme_id,
            codec_kind: plan_params.merkle_codec_kind(),
        };
        let audit_packet = MerkleCustodyChallengeProduct::try_new(
            MerkleCustodyChallengeProductConstructorParams {
                form: audit_form,
                view: MerkleCustodyChallengeView::AuditPacket(
                    MerkleCustodyChallengeAuditPacketView {
                        scheme_id,
                        target_root,
                        total_byte_length: baseline.total_byte_length,
                        challenged_leaf_index: ch_view.challenged_leaf_index,
                        challenge_nonce: ch_view.challenge_nonce,
                        leaf_bytes,
                        merkle_path_bytes,
                    },
                ),
            },
        )
        .map_err(|e| {
            boundary_value_refusal(
                SeedHostOperationKind::ChallengeCustody,
                None,
                SeedHostBoundaryError::MerkleCommitment(e),
                None,
            )
        })?;

        let mut audited_baseline = baseline.clone();
        audited_baseline.audit_status = Some(SeedHostCustodyAuditStatus::LocalOutboard);
        let record = self
            .materialize_holding_record(&audited_baseline, plan_params, Some(expected_output_form))
            .map_err(|e| {
                boundary_value_refusal(SeedHostOperationKind::ChallengeCustody, None, e, None)
            })?;
        let capacity_snapshot = build_capacity_snapshot(&guard, plan_params).map_err(|e| {
            boundary_value_refusal(SeedHostOperationKind::ChallengeCustody, None, e, None)
        })?;
        drop(guard);

        SeedHostOutput::try_new(SeedHostOutputConstructorParams {
            payload: SeedHostOutputPayload::CustodyChallengeVerified {
                holding: record,
                audit_packet,
            },
            capacity_snapshot,
        })
        .map_err(|e| {
            boundary_value_refusal(
                SeedHostOperationKind::ChallengeCustody,
                None,
                SeedHostBoundaryError::Declaration(e),
                None,
            )
        })
    }

    pub(super) fn execute_inspect_archive(
        &self,
        plan_params: SeedHostPlanParams,
        object_role: Option<SeedHostObjectRole>,
        target_root: Option<MerkleRoot>,
        deployment_id: Option<&DeploymentId>,
        holding_kind: Option<SeedHostHoldingKind>,
    ) -> Result<SeedHostOutput, SeedHostError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut holdings = Vec::new();
        for entry in guard.holdings.values() {
            let b = &entry.active;
            if !b.custody_state.is_visible_in_archive() {
                continue;
            }
            if let Some(role) = object_role
                && b.object_role != role
            {
                continue;
            }
            if let Some(root) = target_root
                && b.root != root
            {
                continue;
            }
            if let Some(dep) = deployment_id
                && b.deployment_id.as_ref() != Some(dep)
            {
                continue;
            }
            if let Some(hk) = holding_kind
                && b.holding_kind != hk
            {
                continue;
            }
            if holdings.len() >= MAX_ARCHIVE_HOLDING_RECORDS {
                break;
            }
            let record = self
                .materialize_holding_record(b, plan_params, None)
                .map_err(|e| {
                    boundary_value_refusal(SeedHostOperationKind::InspectArchive, None, e, None)
                })?;
            holdings.push(record);
        }
        let capacity_snapshot = build_capacity_snapshot(&guard, plan_params).map_err(|e| {
            boundary_value_refusal(SeedHostOperationKind::InspectArchive, None, e, None)
        })?;
        drop(guard);

        SeedHostOutput::try_new(SeedHostOutputConstructorParams {
            payload: SeedHostOutputPayload::ArchiveSnapshot { holdings },
            capacity_snapshot,
        })
        .map_err(|e| {
            boundary_value_refusal(
                SeedHostOperationKind::InspectArchive,
                None,
                SeedHostBoundaryError::Declaration(e),
                None,
            )
        })
    }
}
