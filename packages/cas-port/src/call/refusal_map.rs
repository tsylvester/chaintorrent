//! Member-baseline `ResumeByKey` input-slot synthesis and exhaustive `31`-arm `CasCompositionRefusal` mapping onto [`CasTicketEligibleRefusalDetail`] for [`super::call_cas`].

use crate::acceptance::CasCompositionRefusal;
use crate::declaration::{
    CasCommitProvenanceForm, CasCommitProvenanceKind, CasInputSlotForms, CasInputSlotName,
    CasMemberDeclaration, CasOperationKind, CasPinFormDescriptor, CasRootFormDescriptor,
    CasStagePlanParams, CasTarballByteLimit, CasTarballLimitPreset, CasTarballLimitPresetParams,
};
use crate::error::CasTicketEligibleRefusalDetail;

/// Synthesizes member-supported baseline [`CasInputSlotForms`] for `CasInvocationEnvelope::ResumeByKey` calls so `accept_cas_forms` gates policies, ceilings, finality, saga wiring, crash repetition, scopes, and `PinProject`/`UnpinProject` pin forms ahead of port dispatch.
#[must_use]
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

/// Maps all `31` [`CasCompositionRefusal`] variants exhaustively (zero wildcard arms) onto [`CasTicketEligibleRefusalDetail`].
#[must_use]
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
            CasTicketEligibleRefusalDetail::PolicyViolation {
                symlink_policy: plan_params.symlink_policy,
                ciphertext_isolation: plan_params.ciphertext_isolation,
                hit_access_boundary: plan_params.hit_access_boundary,
            }
        }
        CasCompositionRefusal::DeclaredTarballCeilingExceedsProtocolMaximum {
            declared_bytes,
            protocol_max_bytes: _,
        } => CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: declared_bytes,
            max_tarball_bytes: CasTarballByteLimit::from_preset(CasTarballLimitPresetParams {
                preset: CasTarballLimitPreset::Maximum1GiB,
            }),
        },
        CasCompositionRefusal::DeclaredTarballCeilingExceedsMemberLimit {
            declared_limit,
            member_limit,
        } => CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: declared_limit.get(),
            max_tarball_bytes: member_limit,
        },
        CasCompositionRefusal::BoundedQuotaBelowTarballCeiling {
            quota_bytes,
            tarball_ceiling,
        } => CasTicketEligibleRefusalDetail::QuotaExceeded {
            quota_ceiling: quota_bytes,
            pinned_bytes: 0,
            required_bytes: tarball_ceiling.get(),
            available_evictable_bytes: 0,
        },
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
