//! Read-only Option C1 `ChallengeCustody` verification/fault-injection and `InspectArchive` snapshot projection for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, LeafGeometryParams, MAX_CHALLENGE_LEAF_BYTES,
    MAX_CHALLENGE_PATH_BYTES, MerkleCustodyChallengeAuditPacketView, MerkleCustodyChallengeForm,
    MerkleCustodyChallengeProduct, MerkleCustodyChallengeProductConstructorParams,
    MerkleCustodyChallengeRequestView, MerkleCustodyChallengeView, MerkleRoot,
};

use crate::declaration::{
    MAX_ARCHIVE_HOLDING_RECORDS, SeedHostChallengeCustodyRequest, SeedHostCustodyState,
    SeedHostDeclaration, SeedHostInspectArchiveRequest, SeedHostOperationKind, SeedHostOutput,
    SeedHostOutputConstructorParams, SeedHostOutputForm, SeedHostOutputPayload, SeedHostPlanParams,
};
use crate::error::{
    SeedHostAnyDispositionRefusal, SeedHostBoundaryError, SeedHostChallengePacketShape,
    SeedHostCustodyChallengeFailureDetail, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostCustodyChallengeFailureState, SeedHostDispositionCustody, SeedHostError,
    SeedHostErrorParams, SeedHostInfallibleCause, SeedHostPreEffectDisposition,
    SeedHostUnverifiedCustodyState,
};

use super::interface::{
    SUBSTITUTE_BAO_AUTHENTICATION_CUSTOMIZATION, SeedHostChallengeSimulationMode,
};
use super::interface_substitute::SubstituteCustodyState;
use super::invoke_crypto::derive_deterministic_bytes;
use super::invoke_mutations::{
    audit_status_for_member, build_capacity_snapshot, materialize_holding_record,
};

fn challenge_failure(
    declaration: &SeedHostDeclaration,
    params: SeedHostCustodyChallengeFailureDetailParams,
) -> SeedHostError {
    let detail = SeedHostCustodyChallengeFailureDetail::new(params);
    SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::ChallengeCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(declaration.member_id()),
            refusal: SeedHostAnyDispositionRefusal::CustodyChallengeFailed(Box::new(detail)),
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: None,
            },
        },
    })
}

pub(super) struct ChallengeCustodyExecParams<'a> {
    pub(super) declaration: &'a SeedHostDeclaration,
    pub(super) digest_secret: &'a SecretWrapper,
    pub(super) plan_params: SeedHostPlanParams,
    pub(super) expected_output_form: &'a SeedHostOutputForm,
    pub(super) req: &'a SeedHostChallengeCustodyRequest,
    pub(super) target_root: MerkleRoot,
    pub(super) ch_view: &'a MerkleCustodyChallengeRequestView,
}

pub(super) fn execute_challenge_custody(
    params: ChallengeCustodyExecParams<'_>,
    state: &SubstituteCustodyState,
) -> Result<SeedHostOutput, SeedHostError> {
    let declaration = params.declaration;
    let digest_secret = params.digest_secret;
    let plan_params = params.plan_params;
    let expected_output_form = params.expected_output_form;
    let req = params.req;
    let target_root = params.target_root;
    let ch_view = params.ch_view;
    let object_role = req.object_role();
    let key = (object_role, target_root);
    let request_shape = Some(SeedHostChallengePacketShape::Request {
        codec_kind: plan_params.merkle_codec_kind(),
    });
    let audit_shape = Some(SeedHostChallengePacketShape::AuditPacket {
        codec_kind: plan_params.merkle_codec_kind(),
    });

    let active_mode = state
        .challenge_overrides
        .get(&key)
        .copied()
        .unwrap_or(state.default_challenge_mode);

    let Some(entry) = state.holdings.get(&key) else {
        return Err(challenge_failure(
            declaration,
            SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                    observed_custody_state: None,
                },
            },
        ));
    };

    let baseline = &entry.active;
    match baseline.custody_state {
        SeedHostCustodyState::Provisional => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state: SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                        observed_custody_state: Some(SeedHostUnverifiedCustodyState::Provisional),
                    },
                },
            ));
        }
        SeedHostCustodyState::ResumingTransfer => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state: SeedHostCustodyChallengeFailureState::UnverifiedCustodyState {
                        observed_custody_state: Some(
                            SeedHostUnverifiedCustodyState::ResumingTransfer,
                        ),
                    },
                },
            ));
        }
        SeedHostCustodyState::VerifiedSeeding | SeedHostCustodyState::VerifiedPaused => {}
    }

    match active_mode {
        SeedHostChallengeSimulationMode::FalsePossessionMissingBytes => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state:
                        SeedHostCustodyChallengeFailureState::FalsePossessionMissingObject {
                            observed_custody_state: Some(baseline.custody_state),
                        },
                },
            ));
        }
        SeedHostChallengeSimulationMode::UnmappedExternalLocator => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: request_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state: SeedHostCustodyChallengeFailureState::ExternalLocatorUnmapped {
                        observed_custody_state: Some(baseline.custody_state),
                    },
                },
            ));
        }
        SeedHostChallengeSimulationMode::MismatchedAuditRelation => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: audit_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state:
                        SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                            observed_custody_state: Some(baseline.custody_state),
                        },
                },
            ));
        }
        SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf => {
            return Err(challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: audit_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state:
                        SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                            observed_custody_state: Some(baseline.custody_state),
                        },
                },
            ));
        }
        SeedHostChallengeSimulationMode::AuthenticCustody => {}
    }

    if declaration.member_id().is_delegated()
        && !req.locators().is_empty()
        && !baseline.locators.is_empty()
        && !req
            .locators()
            .iter()
            .any(|loc| baseline.locators.contains(loc))
    {
        return Err(challenge_failure(
            declaration,
            SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state: SeedHostCustodyChallengeFailureState::ExternalLocatorUnmapped {
                    observed_custody_state: Some(baseline.custody_state),
                },
            },
        ));
    }

    if ch_view.total_byte_length != baseline.total_byte_length {
        return Err(challenge_failure(
            declaration,
            SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state:
                    SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                        observed_custody_state: Some(baseline.custody_state),
                    },
            },
        ));
    }

    let scheme_id = ch_view.scheme_id;
    let total_leaves = scheme_id.total_leaf_count(baseline.total_byte_length);
    if ch_view.challenged_leaf_index >= total_leaves {
        return Err(challenge_failure(
            declaration,
            SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state:
                    SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                        observed_custody_state: Some(baseline.custody_state),
                    },
            },
        ));
    }

    let expected_leaf_len_u32 = scheme_id
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: baseline.total_byte_length,
            leaf_index: ch_view.challenged_leaf_index,
        })
        .unwrap_or(0_u32);
    if expected_leaf_len_u32 != ch_view.expected_leaf_byte_length {
        return Err(challenge_failure(
            declaration,
            SeedHostCustodyChallengeFailureDetailParams {
                object_role,
                target_root,
                challenge_shape: request_shape,
                challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                failure_state:
                    SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                        observed_custody_state: Some(baseline.custody_state),
                    },
            },
        ));
    }

    let expected_leaf_len = usize::try_from(expected_leaf_len_u32)
        .unwrap_or(0_usize)
        .min(MAX_CHALLENGE_LEAF_BYTES);
    let leaf_stride = scheme_id.leaf_byte_length();
    let leaf_bytes = if let Some(stored) = &baseline.object_bytes {
        let start = usize::try_from(ch_view.challenged_leaf_index)
            .ok()
            .and_then(|idx| idx.checked_mul(leaf_stride));
        match start.and_then(|s| stored.get(s..s.saturating_add(expected_leaf_len))) {
            Some(slice) => slice.to_vec(),
            None => synthesize_leaf_bytes(
                digest_secret,
                target_root,
                ch_view.challenged_leaf_index,
                expected_leaf_len,
            ),
        }
    } else {
        synthesize_leaf_bytes(
            digest_secret,
            target_root,
            ch_view.challenged_leaf_index,
            expected_leaf_len,
        )
    };

    let path_len = scheme_id
        .expected_single_leaf_path_byte_length(LeafGeometryParams {
            total_byte_length: baseline.total_byte_length,
            leaf_index: ch_view.challenged_leaf_index,
        })
        .unwrap_or(8_usize)
        .clamp(8_usize, MAX_CHALLENGE_PATH_BYTES);
    let mut path_ctx = Vec::with_capacity(112_usize);
    path_ctx.extend_from_slice(target_root.as_bytes());
    path_ctx.extend_from_slice(&ch_view.challenge_nonce);
    path_ctx.extend_from_slice(&ch_view.challenged_leaf_index.to_le_bytes());
    let mut authentication_path_bytes = derive_deterministic_bytes(
        digest_secret,
        SUBSTITUTE_BAO_AUTHENTICATION_CUSTOMIZATION,
        &path_ctx,
        path_len,
    );
    authentication_path_bytes[..8].copy_from_slice(&baseline.total_byte_length.to_le_bytes());

    let audit_form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id,
        codec_kind: plan_params.merkle_codec_kind(),
    };
    let audit_packet =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: audit_form,
            view: MerkleCustodyChallengeView::AuditPacket(MerkleCustodyChallengeAuditPacketView {
                scheme_id,
                challenge_nonce: ch_view.challenge_nonce,
                target_root,
                total_byte_length: baseline.total_byte_length,
                challenged_leaf_index: ch_view.challenged_leaf_index,
                leaf_bytes,
                merkle_path_bytes: authentication_path_bytes,
            }),
        })
        .map_err(|_| {
            challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: audit_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state:
                        SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
                            observed_custody_state: Some(baseline.custody_state),
                        },
                },
            )
        })?;

    let _ = audit_packet
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: audit_form,
            expected_request: Some(req.challenge_request()),
        })
        .map_err(|_| {
            challenge_failure(
                declaration,
                SeedHostCustodyChallengeFailureDetailParams {
                    object_role,
                    target_root,
                    challenge_shape: audit_shape,
                    challenged_leaf_index: Some(ch_view.challenged_leaf_index),
                    failure_state:
                        SeedHostCustodyChallengeFailureState::ChallengeResponseRelationMismatch {
                            observed_custody_state: Some(baseline.custody_state),
                        },
                },
            )
        })?;

    let mut verified_baseline = baseline.clone();
    verified_baseline.audit_status = Some(audit_status_for_member(declaration));
    let holding = materialize_holding_record(
        digest_secret,
        &verified_baseline,
        plan_params,
        Some(expected_output_form),
    )
    .map_err(|b| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::ChallengeCustody),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(b),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
        })
    })?;
    let snapshot = build_capacity_snapshot(state, plan_params);
    SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::CustodyChallengeVerified {
            holding,
            audit_packet,
        },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::ChallengeCustody),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(e)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
        })
    })
}

fn synthesize_leaf_bytes(
    digest_secret: &SecretWrapper,
    root: MerkleRoot,
    leaf_index: u64,
    expected_len: usize,
) -> Vec<u8> {
    if expected_len == 0_usize {
        return Vec::new();
    }
    let mut ctx = Vec::with_capacity(80_usize);
    ctx.extend_from_slice(root.as_bytes());
    ctx.extend_from_slice(&leaf_index.to_le_bytes());
    derive_deterministic_bytes(
        digest_secret,
        SUBSTITUTE_BAO_AUTHENTICATION_CUSTOMIZATION,
        &ctx,
        expected_len,
    )
}

pub(super) fn execute_inspect_archive(
    declaration: &SeedHostDeclaration,
    digest_secret: &SecretWrapper,
    state: &SubstituteCustodyState,
    plan_params: SeedHostPlanParams,
    req: &SeedHostInspectArchiveRequest,
    decoded_target_root: Option<MerkleRoot>,
) -> Result<SeedHostOutput, SeedHostError> {
    let scope = declaration.authority_scope();
    let mut holdings = Vec::new();
    let mut truncated = false;

    for (&(role, root), entry) in &state.holdings {
        if !scope.admitted_object_roles().contains(&role)
            || !scope
                .admitted_commitment_schemes()
                .contains(&root.scheme_id())
        {
            continue;
        }
        if let Some(plan_role) = plan_params.object_role()
            && role != plan_role
        {
            continue;
        }
        if let Some(req_role) = req.object_role()
            && role != req_role
        {
            continue;
        }
        if let Some(target) = decoded_target_root
            && root != target
        {
            continue;
        }
        // Only archive-visible committed baseline records appear in InspectArchive.
        let visible_baseline = if entry.active.custody_state.is_visible_in_archive() {
            &entry.active
        } else if let Some(ref baseline) = entry.committed_baseline
            && baseline.custody_state.is_visible_in_archive()
        {
            baseline
        } else {
            continue;
        };

        if let Some(dep_filter) = req.deployment_id()
            && visible_baseline.deployment_id.as_ref() != Some(dep_filter)
        {
            continue;
        }
        if let Some(plan_hk) = plan_params.holding_kind()
            && visible_baseline.holding_kind != plan_hk
        {
            continue;
        }
        if let Some(req_hk) = req.holding_kind()
            && visible_baseline.holding_kind != req_hk
        {
            continue;
        }
        if holdings.len() >= MAX_ARCHIVE_HOLDING_RECORDS {
            truncated = true;
            break;
        }
        if let Ok(record) =
            materialize_holding_record(digest_secret, visible_baseline, plan_params, None)
        {
            holdings.push(record);
        }
    }

    if truncated {
        tracing::info!(
            setting = "declaration.max_archive_holding_records",
            max_archive_holding_records = MAX_ARCHIVE_HOLDING_RECORDS,
            "archive snapshot bounded to declaration ceiling"
        );
    }

    let snapshot = build_capacity_snapshot(state, plan_params);
    SeedHostOutput::try_new(SeedHostOutputConstructorParams {
        payload: SeedHostOutputPayload::ArchiveSnapshot { holdings },
        capacity_snapshot: snapshot,
    })
    .map_err(|e| {
        SeedHostError::new(SeedHostErrorParams {
            operation: Some(SeedHostOperationKind::InspectArchive),
            cause: SeedHostInfallibleCause::AnyDispositionRefusal {
                member_id: Some(declaration.member_id()),
                refusal: SeedHostAnyDispositionRefusal::BoundaryValidation {
                    slot: None,
                    source: Box::new(SeedHostBoundaryError::Declaration(e)),
                },
                custody: SeedHostDispositionCustody::PreEffect {
                    disposition: SeedHostPreEffectDisposition::ValueRefusal,
                    unconsumed_single_use_ticket: None,
                },
            },
        })
    })
}
