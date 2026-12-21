//! Direct `"cas_substitute_invoke"` `tracing` instrumentation, exhaustive `CasCompositionRefusal` mapping, and borrow-only product receipt decoding and payload fingerprinting for [`super::CasPortSubstitute`].

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleOutboardView, MerkleRootNarrowing, MerkleRootProduct,
    MerkleRootView, MerkleVerifiedSliceView,
};

use crate::acceptance::CasCompositionRefusal;
use crate::declaration::{
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasIdentifier, CasInputSlotForms,
    CasInputSlotName, CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor,
    CasRootFormDescriptor, CasStagePlanParams, CasTarballByteLimit, CasTarballLimitPreset,
    CasTarballLimitPresetParams,
};
use crate::error::{CasErrorCauseRef, CasTicketEligibleRefusalDetail};
use crate::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInputFingerprintParams, CasOperationInput, CasPortParams, MAX_CAS_COMMIT_SLICE_COUNT,
};

use super::interface::{CAS_SUBSTITUTE_FINGERPRINT_CONTEXT, CasSubstituteState};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

pub(super) fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        encoded.push(char::from(LOWER_HEX_DIGITS[high]));
        encoded.push(char::from(LOWER_HEX_DIGITS[low]));
    }
    encoded
}

pub(super) fn make_substitute_invoke_span(
    member: CasIdentifier,
    params: CasPortParams,
    payload: &CasCallPayload,
    active_state: CasSubstituteState,
) -> tracing::Span {
    let run_key_hex = encode_lower_hex(payload.idempotency_key.correlation_id());
    let stage_id_hex = encode_lower_hex(payload.idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "cas_substitute_invoke",
        run_key = %run_key_hex,
        stage_id = %stage_id_hex,
        run_key_scope = payload.idempotency_key.scope_kind().name(),
        run_key_issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        operation = params.plan_params.operation.name(),
        member = member.name(),
        envelope = payload.envelope.kind().name(),
        substitute_state = active_state.name(),
    )
}

pub(super) fn emit_substitute_outcome_event(
    outcome: Result<&crate::port::CasOutput, &crate::error::CasError>,
) {
    match outcome {
        Ok(output) => {
            tracing::info!(
                outcome = "ok",
                duration_millis = 0_u64,
                operation = output.operation_kind().name(),
                has_fencing_token = output.settled_fencing_token().is_some(),
                "cas_substitute_invoke completed"
            );
        }
        Err(error) => {
            let cause_summary = match error.cause() {
                CasErrorCauseRef::Refusal { detail, .. } => detail.to_string(),
                CasErrorCauseRef::Member { identifier, .. } => {
                    format!("opaque_member_source({})", identifier.name())
                }
            };
            let ticket_summary = match error.unconsumed_single_use_ticket_form() {
                Some(form) => format!("{form:?}"),
                None => "none".to_owned(),
            };
            tracing::warn!(
                outcome = "err",
                duration_millis = 0_u64,
                operation = error.operation().name(),
                disposition = error.disposition().name(),
                recovery_action = error.recovery_action().name(),
                cause = %cause_summary,
                single_use_ticket_form = %ticket_summary,
                "cas_substitute_invoke failed"
            );
        }
    }
}

pub(super) fn emit_setting_event(setting: &'static str, detail: &'static str) {
    tracing::info!(setting = setting, detail = detail, "cas_substitute setting");
}

pub(super) fn synthesize_resume_baseline_input_forms(
    declaration: &CasMemberDeclaration,
    operation: CasOperationKind,
) -> CasInputSlotForms {
    let baseline_root = declaration.accepted_root_forms().iter().next().copied();
    let target_root_form = baseline_root.map(CasRootFormDescriptor::into_merkle_root_form);
    match operation {
        CasOperationKind::CommitArtifact => {
            let commit_provenance_form = if declaration
                .accepted_commit_provenance_kinds()
                .contains(&CasCommitProvenanceKind::PublicUpstreamIngest)
            {
                Some(CasCommitProvenanceForm::PublicUpstreamIngest)
            } else {
                declaration
                    .accepted_deployment_id_forms()
                    .iter()
                    .next()
                    .copied()
                    .map(|deployment_id_form| {
                        CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                            deployment_id_form,
                            reauthorizable_after_eviction: true,
                        }
                    })
            };
            CasInputSlotForms {
                target_root_form,
                tarball_outboard_form: baseline_root
                    .map(CasRootFormDescriptor::into_merkle_outboard_form),
                tarball_verified_slice_form: baseline_root
                    .map(CasRootFormDescriptor::into_merkle_verified_slice_form),
                commit_provenance_form,
                project_pin_form: None,
                single_use_ticket_form: None,
            }
        }
        CasOperationKind::FinalizeCommit
        | CasOperationKind::CompensateCommit
        | CasOperationKind::ServeHit => CasInputSlotForms {
            target_root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: None,
            single_use_ticket_form: None,
        },
        CasOperationKind::PinProject => CasInputSlotForms {
            target_root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
            single_use_ticket_form: None,
        },
        CasOperationKind::UnpinProject => CasInputSlotForms {
            target_root_form,
            tarball_outboard_form: None,
            tarball_verified_slice_form: None,
            commit_provenance_form: None,
            project_pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
            single_use_ticket_form: None,
        },
        CasOperationKind::EnforceQuotaEviction | CasOperationKind::InspectCachePolicy => {
            CasInputSlotForms {
                target_root_form: None,
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form: None,
            }
        }
    }
}

pub(super) fn map_composition_refusal(
    plan_params: CasStagePlanParams,
    refusal: CasCompositionRefusal,
) -> CasTicketEligibleRefusalDetail {
    match refusal {
        CasCompositionRefusal::SymlinkPolicyViolation { requested_policy } => {
            CasTicketEligibleRefusalDetail::PolicyViolation {
                symlink_policy: requested_policy,
                ciphertext_isolation: plan_params.ciphertext_isolation,
                hit_access_boundary: plan_params.hit_access_boundary,
            }
        }
        CasCompositionRefusal::CiphertextStoreCoupling {
            requested_isolation,
        } => CasTicketEligibleRefusalDetail::PolicyViolation {
            symlink_policy: plan_params.symlink_policy,
            ciphertext_isolation: requested_isolation,
            hit_access_boundary: plan_params.hit_access_boundary,
        },
        CasCompositionRefusal::HitRequiresRemoteOrAuthorization { requested_boundary } => {
            CasTicketEligibleRefusalDetail::PolicyViolation {
                symlink_policy: plan_params.symlink_policy,
                ciphertext_isolation: plan_params.ciphertext_isolation,
                hit_access_boundary: requested_boundary,
            }
        }
        CasCompositionRefusal::UnacceptedQuotaMode { .. }
        | CasCompositionRefusal::UnacceptedEvictionForm { .. }
        | CasCompositionRefusal::ZeroDeclaredTarballByteCeiling
        | CasCompositionRefusal::ReadOnlyOperationRequestsFinality { .. }
        | CasCompositionRefusal::ReadOnlyOperationWiresSagaHandlers { .. }
        | CasCompositionRefusal::MissingIrreversibleFinalityMode { .. }
        | CasCompositionRefusal::TerminalFinalityForbidden { .. }
        | CasCompositionRefusal::UnacceptedOperationFinalityMode { .. }
        | CasCompositionRefusal::PostEffectRefusalRequiresCompensableStage { .. }
        | CasCompositionRefusal::CompensableStageMissingSagaWiring { .. }
        | CasCompositionRefusal::ResumableStageWiresCompensableHandlers { .. }
        | CasCompositionRefusal::UnadmittedCrashRepetition { .. } => {
            if matches!(
                refusal,
                CasCompositionRefusal::ZeroDeclaredTarballByteCeiling
            ) {
                emit_setting_event(
                    "plan_params.declared_tarball_byte_ceiling",
                    "zero_declared_tarball_ceiling",
                );
            }
            if matches!(refusal, CasCompositionRefusal::UnacceptedQuotaMode { .. }) {
                emit_setting_event("plan_params.quota_form", "unaccepted_quota_mode");
            }
            CasTicketEligibleRefusalDetail::PolicyViolation {
                symlink_policy: plan_params.symlink_policy,
                ciphertext_isolation: plan_params.ciphertext_isolation,
                hit_access_boundary: plan_params.hit_access_boundary,
            }
        }
        CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
            declared_bytes,
            protocol_max_bytes: _,
        } => {
            emit_setting_event(
                "plan_params.declared_tarball_byte_ceiling",
                "exceeds_protocol_maximum",
            );
            CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes: declared_bytes,
                max_tarball_bytes: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
                    preset: CasTarballLimitPreset::Maximum1GiB,
                }),
            }
        }
        CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
            declared_limit,
            member_limit,
        } => {
            emit_setting_event(
                "plan_params.declared_tarball_byte_ceiling",
                "exceeds_member_limit",
            );
            CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes: declared_limit.get(),
                max_tarball_bytes: member_limit,
            }
        }
        CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
            quota_bytes,
            tarball_ceiling,
        } => {
            emit_setting_event("plan_params.quota_form", "quota_below_tarball_ceiling");
            CasTicketEligibleRefusalDetail::QuotaExceeded {
                quota_ceiling: quota_bytes,
                pinned_bytes: 0,
                required_bytes: tarball_ceiling.get(),
                available_evictable_bytes: 0,
            }
        }
        CasCompositionRefusal::UnacceptedExecutionScope {
            operation: _,
            requested_scope,
        } => CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
            actual_scope: requested_scope,
        },
        CasCompositionRefusal::SecretSingleUseTicketForbidden {
            single_use_form: _,
            secret_form,
        } => CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas { secret_form },
        CasCompositionRefusal::SingleUseTicketByteLengthOutOfBounds { .. }
        | CasCompositionRefusal::PublicSingleUseTicketNotAdmittedByMember { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::SingleUseTicket,
            }
        }
        CasCompositionRefusal::UnexpectedInputSlot { operation: _, slot }
        | CasCompositionRefusal::MissingRequiredInputSlot { operation: _, slot } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            }
        }
        CasCompositionRefusal::NonPlaintextPublicCtMerkle512RootForm {
            operation: _,
            actual_form,
        } => CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form },
        CasCompositionRefusal::UnacceptedRootForm { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            }
        }
        CasCompositionRefusal::CommitArtifactSlotCodecOrRoleMismatch {
            root_form,
            outboard_form,
            verified_slice_form: _,
        } => {
            let expected_slot = if outboard_form != root_form.into_merkle_outboard_form() {
                CasInputSlotName::TarballOutboard
            } else {
                CasInputSlotName::TarballVerifiedSlice
            };
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal { expected_slot }
        }
        CasCompositionRefusal::UnacceptedCommitProvenanceKind { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::CommitProvenance,
            }
        }
        CasCompositionRefusal::UnacceptedAuthorizedDeploymentIdForm { deployment_id_form } => {
            CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal { deployment_id_form }
        }
        CasCompositionRefusal::InvalidOperationPinForm { .. }
        | CasCompositionRefusal::UnacceptedPinForm { .. } => {
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::ProjectPin,
            }
        }
    }
}

pub(super) struct DecodedTargetRoot {
    pub(super) root_form: CasRootFormDescriptor,
    pub(super) verified_root: CtMerkle512Root,
}

pub(super) struct DecodedCommitReceipts {
    pub(super) target: DecodedTargetRoot,
    pub(super) outboard_view: MerkleOutboardView,
    pub(super) slice_views: Vec<MerkleVerifiedSliceView>,
}

pub(super) fn decode_target_root_receipt(
    target_root: &MerkleRootProduct,
) -> Result<DecodedTargetRoot, Box<CasTicketEligibleRefusalDetail>> {
    let actual_form = target_root.form();
    let root_form =
        CasRootFormDescriptor::try_from_merkle_root_form(actual_form).map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form })
        })?;
    let decoded = target_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: actual_form,
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            })
        })?;
    let merkle_root = match decoded.view {
        MerkleRootView::PlaintextPublic { root } => root,
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form },
            ));
        }
    };
    let verified_root = match merkle_root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(root) => root,
        MerkleRootNarrowing::Blake3Bao1k(_) => {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected { actual_form },
            ));
        }
    };
    Ok(DecodedTargetRoot {
        root_form,
        verified_root,
    })
}

pub(super) fn decode_commit_artifact_receipts(
    commit: &CasCommitArtifactInput,
) -> Result<DecodedCommitReceipts, Box<CasTicketEligibleRefusalDetail>> {
    if commit.tarball_slices.is_empty() || commit.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT
    {
        emit_setting_event("MAX_CAS_COMMIT_SLICE_COUNT", "slice_count_out_of_bounds");
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballVerifiedSlice,
            },
        ));
    }
    let target = decode_target_root_receipt(&commit.target_root)?;
    let expected_outboard_form = target.root_form.into_merkle_outboard_form();
    let outboard_view = commit
        .tarball_outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: expected_outboard_form,
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TarballOutboard,
            })
        })?
        .view;
    let expected_slice_form = target.root_form.into_merkle_verified_slice_form();
    let mut slice_views = Vec::with_capacity(commit.tarball_slices.len());
    for slice in &commit.tarball_slices {
        let decoded = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: expected_slice_form,
            })
            .map_err(|_| {
                Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballVerifiedSlice,
                })
            })?;
        slice_views.push(decoded.view);
    }
    match &commit.commit_provenance {
        CasCommitProvenanceInput::PublicUpstreamIngest => {}
        CasCommitProvenanceInput::AuthorizedCiphertextDecryption { deployment_id, .. } => {
            let form = deployment_id.form_descriptor();
            deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: form,
                })
                .map_err(|_| {
                    Box::new(
                        CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
                            deployment_id_form: form,
                        },
                    )
                })?;
        }
    }
    Ok(DecodedCommitReceipts {
        target,
        outboard_view,
        slice_views,
    })
}

pub(super) fn validate_fresh_input_receipts_and_fingerprint(
    input: &CasInput,
    plan_params: &CasStagePlanParams,
    fingerprint_key: &SecretWrapper,
) -> Result<InputFingerprint, Box<CasTicketEligibleRefusalDetail>> {
    if let Some(ticket) = &input.single_use_ticket {
        let expected_form = ticket.form_descriptor();
        ticket
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: expected_form,
            })
            .map_err(|_| {
                Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::SingleUseTicket,
                })
            })?;
        let _ = ticket.expose_for_custody().map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::SingleUseTicket,
            })
        })?;
    }
    match &input.operation_input {
        CasOperationInput::CommitArtifact(commit) => {
            let _ = decode_commit_artifact_receipts(commit)?;
        }
        CasOperationInput::FinalizeCommit(finalize) => {
            let _ = decode_target_root_receipt(&finalize.target_root)?;
        }
        CasOperationInput::CompensateCommit(compensate) => {
            let _ = decode_target_root_receipt(&compensate.target_root)?;
        }
        CasOperationInput::ServeHit(serve) => {
            let _ = decode_target_root_receipt(&serve.target_root)?;
        }
        CasOperationInput::PinProject(pin) => {
            let _ = decode_target_root_receipt(&pin.target_root)?;
        }
        CasOperationInput::UnpinProject(unpin) => {
            let _ = decode_target_root_receipt(&unpin.target_root)?;
        }
        CasOperationInput::EnforceQuotaEviction(_) | CasOperationInput::InspectCachePolicy(_) => {}
    }
    input
        .input_fingerprint(CasInputFingerprintParams {
            plan_params,
            secret_key: fingerprint_key,
            digest_key: fingerprint_key.expose_secret_bytes(),
            caller_context: CAS_SUBSTITUTE_FINGERPRINT_CONTEXT,
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            })
        })
}
