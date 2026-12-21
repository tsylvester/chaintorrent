//! Commit and resume execution helpers for [`super::test_harness::InMemoryTestPort`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleOutboardParams,
    DecodeMerkleVerifiedSliceParams, MERKLE_ROOT_BYTE_LENGTH,
};

use crate::declaration::{
    CasFinalityMode, CasInputSlotName, CasOperationKind, CasPinFormDescriptor, CasTarballByteLimit,
    CasTarballByteLimitConstructorParams, MAX_CAS_TARBALL_BYTE_LENGTH,
};
use crate::error::CasTicketEligibleRefusalDetail;
use crate::port::{
    CasCommitArtifactInput, CasCommitArtifactOutput, CasCommitProvenanceInput, CasCommitVisibility,
    CasCommittedArtifact, CasCompensateCommitOutput, CasCompensationOutcomeKind,
    CasEnforceQuotaEvictionOutput, CasInspectCachePolicyOutput, CasOutput, CasPortParams,
    build_cas_commit_artifact_output, build_cas_finalize_commit_output,
    build_cas_inspect_cache_policy_output, build_cas_pin_project_output,
    build_cas_serve_hit_output, build_cas_unpin_project_output,
};

use super::interface::{DecodedTestRoot, InternalTestPortExecuteReturn};
use super::test_harness::{InMemoryTestPort, PortFaultMode, PortInnerState, StoredTarballEntry};

impl InMemoryTestPort {
    pub(super) fn handle_resume(
        state: &mut PortInnerState,
        params: CasPortParams,
    ) -> InternalTestPortExecuteReturn {
        state.resume_invocations = state.resume_invocations.saturating_add(1);
        let token = Self::take_token(state);
        let report = Self::build_policy_report(state, params, false);
        Ok(match params.plan_params.operation {
            CasOperationKind::EnforceQuotaEviction => {
                CasOutput::EnforceQuotaEviction(CasEnforceQuotaEvictionOutput {
                    cache_policy_report: report,
                    settled_fencing_token: token,
                })
            }
            CasOperationKind::CompensateCommit => {
                CasOutput::CompensateCommit(CasCompensateCommitOutput {
                    compensated_root: CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                        bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
                    })
                    .expect("non-zero root"),
                    disposition: CasCompensationOutcomeKind::AlreadyAbsentOrCompensated,
                    settled_fencing_token: token,
                })
            }
            CasOperationKind::CommitArtifact => {
                let mut out = build_cas_commit_artifact_output(Default::default());
                out.cache_policy_report = report;
                out.settled_fencing_token = token;
                CasOutput::CommitArtifact(out)
            }
            CasOperationKind::FinalizeCommit => {
                let mut out = build_cas_finalize_commit_output(Default::default());
                out.settled_fencing_token = token;
                CasOutput::FinalizeCommit(out)
            }
            CasOperationKind::PinProject => {
                let mut out = build_cas_pin_project_output(Default::default());
                out.settled_fencing_token = token;
                CasOutput::PinProject(out)
            }
            CasOperationKind::UnpinProject => {
                let mut out = build_cas_unpin_project_output(Default::default());
                out.settled_fencing_token = token;
                CasOutput::UnpinProject(out)
            }
            CasOperationKind::ServeHit => {
                CasOutput::ServeHit(build_cas_serve_hit_output(Default::default()))
            }
            CasOperationKind::InspectCachePolicy => {
                CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
                    cache_policy_report: report,
                })
            }
        })
    }

    pub(super) fn handle_commit(
        &self,
        state: &mut PortInnerState,
        params: CasPortParams,
        commit: CasCommitArtifactInput,
        ticket: Option<SingleUseWrapper>,
    ) -> InternalTestPortExecuteReturn {
        let op = CasOperationKind::CommitArtifact;
        let DecodedTestRoot {
            root_form,
            verified_root,
        } = match Self::decode_root(&commit.target_root) {
            Ok(pair) => pair,
            Err(detail) => {
                if self.fault_mode == PortFaultMode::AcceptMalformedEncoding {
                    return Ok(CasOutput::InspectCachePolicy(
                        build_cas_inspect_cache_policy_output(Default::default()),
                    ));
                }
                return Err(self.refusal_error(op, *detail, ticket));
            }
        };
        let decoded_outboard =
            match commit
                .tarball_outboard
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: root_form.into_merkle_outboard_form(),
                }) {
                Ok(outboard) => outboard,
                Err(_) => {
                    if self.fault_mode == PortFaultMode::AcceptMalformedEncoding {
                        let token = Self::take_token(state);
                        let report = Self::build_policy_report(state, params, false);
                        return Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
                            committed_artifact: CasCommittedArtifact {
                                committed_root: commit.target_root,
                                verified_root,
                                root_form,
                                tarball_byte_length: 0,
                                commit_visibility: CasCommitVisibility::ServeableFinalized,
                                deduplicated_existing: false,
                                active_pin_count: 0,
                            },
                            cache_policy_report: report,
                            settled_fencing_token: token,
                        }));
                    }
                    return Err(self.refusal_error(
                        op,
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::TarballOutboard,
                        },
                        ticket,
                    ));
                }
            };
        let total_len = decoded_outboard.view.total_byte_length;
        if self.fault_mode != PortFaultMode::AcceptOutsideTarballCeiling
            && let Some(ceiling) = params.plan_params.declared_tarball_byte_ceiling
            && total_len > ceiling
        {
            let max_limit = CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams {
                max_tarball_bytes: ceiling.clamp(1, MAX_CAS_TARBALL_BYTE_LENGTH),
            })
            .expect("valid ceiling");
            return Err(self.refusal_error(
                op,
                CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                    actual_bytes: total_len,
                    max_tarball_bytes: max_limit,
                },
                ticket,
            ));
        }
        let expected_merkle_root = verified_root.into_merkle_root();
        let mut mismatched_stream = decoded_outboard.view.root != expected_merkle_root;
        let mut covered = 0_u64;
        for (idx, slice) in commit.tarball_slices.iter().enumerate() {
            let decoded_slice = match slice.decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: root_form.into_merkle_verified_slice_form(),
            }) {
                Ok(s) => s,
                Err(_) => {
                    if self.fault_mode == PortFaultMode::AcceptMalformedEncoding {
                        let token = Self::take_token(state);
                        let report = Self::build_policy_report(state, params, false);
                        return Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
                            committed_artifact: CasCommittedArtifact {
                                committed_root: commit.target_root,
                                verified_root,
                                root_form,
                                tarball_byte_length: total_len,
                                commit_visibility: CasCommitVisibility::ServeableFinalized,
                                deduplicated_existing: false,
                                active_pin_count: 0,
                            },
                            cache_policy_report: report,
                            settled_fencing_token: token,
                        }));
                    }
                    return Err(self.refusal_error(
                        op,
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::TarballVerifiedSlice,
                        },
                        ticket,
                    ));
                }
            };
            if decoded_slice.view.root != expected_merkle_root
                || decoded_slice.view.total_byte_length != total_len
            {
                mismatched_stream = true;
            }
            if total_len == 0 {
                if idx > 0 || decoded_slice.view.slice_start != 0 {
                    mismatched_stream = true;
                }
            } else if decoded_slice.view.slice_start != covered {
                mismatched_stream = true;
            } else {
                let len_u64 = u64::try_from(decoded_slice.view.slice_bytes.len()).unwrap_or(0);
                covered = covered.saturating_add(len_u64);
            }
        }
        if covered != total_len {
            mismatched_stream = true;
        }
        if let CasCommitProvenanceInput::AuthorizedCiphertextDecryption { deployment_id, .. } =
            &commit.commit_provenance
            && deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: deployment_id.form_descriptor(),
                })
                .is_err()
            && self.fault_mode != PortFaultMode::AcceptMalformedEncoding
        {
            return Err(self.refusal_error(
                op,
                CasTicketEligibleRefusalDetail::DeploymentProvenanceRefusal {
                    deployment_id_form: deployment_id.form_descriptor(),
                },
                ticket,
            ));
        }
        if mismatched_stream {
            if self.fault_mode == PortFaultMode::ServeMismatchedStream {
                let entry = StoredTarballEntry {
                    committed_root: commit.target_root.clone(),
                    verified_root,
                    root_form,
                    tarball_outboard: commit.tarball_outboard.clone(),
                    tarball_slices: commit.tarball_slices.clone(),
                    tarball_byte_length: total_len,
                    visibility: CasCommitVisibility::ServeableFinalized,
                    pins: BTreeSet::new(),
                };
                state.entries.insert(verified_root, entry);
            }
            return Err(self.refusal_error(
                op,
                CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                    declared_total_bytes: total_len,
                    received_bytes: covered,
                },
                ticket,
            ));
        }

        let visibility = match params.plan_params.requested_finality {
            Some(CasFinalityMode::Compensable) => CasCommitVisibility::ProvisionalAwaitingFinalizer,
            Some(CasFinalityMode::Resumable | CasFinalityMode::Terminal) | None => {
                CasCommitVisibility::ServeableFinalized
            }
        };
        let deduplicated_existing = state.entries.contains_key(&verified_root);
        let entry = state
            .entries
            .entry(verified_root)
            .or_insert_with(|| StoredTarballEntry {
                committed_root: commit.target_root.clone(),
                verified_root,
                root_form,
                tarball_outboard: commit.tarball_outboard,
                tarball_slices: commit.tarball_slices,
                tarball_byte_length: total_len,
                visibility,
                pins: BTreeSet::new(),
            });
        if visibility == CasCommitVisibility::ServeableFinalized {
            entry.visibility = CasCommitVisibility::ServeableFinalized;
        }
        if commit.pin_slot.pin_form == CasPinFormDescriptor::LiveProjectPinned
            && let Some(pin_id) = commit.pin_slot.project_pin_id
        {
            entry.pins.insert(pin_id);
        }
        let active_pin_count = u64::try_from(entry.pins.len()).unwrap_or(u64::MAX);
        let token = Self::take_token(state);
        let exposes_warnings = commit
            .commit_provenance
            .requires_non_reauthorizable_eviction_warning();
        let report = Self::build_policy_report(state, params, exposes_warnings);
        let committed_artifact = CasCommittedArtifact {
            committed_root: commit.target_root,
            verified_root,
            root_form,
            tarball_byte_length: total_len,
            commit_visibility: visibility,
            deduplicated_existing,
            active_pin_count,
        };
        if self.fault_mode == PortFaultMode::WrongOperationOutput {
            return Ok(CasOutput::EnforceQuotaEviction(
                CasEnforceQuotaEvictionOutput {
                    cache_policy_report: report,
                    settled_fencing_token: token,
                },
            ));
        }
        if self.fault_mode == PortFaultMode::WrongSlotFormsOutput {
            let mut bad_report = report;
            bad_report.exposes_eviction_warnings = !bad_report.exposes_eviction_warnings;
            return Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
                committed_artifact,
                cache_policy_report: bad_report,
                settled_fencing_token: token,
            }));
        }
        if self.fault_mode == PortFaultMode::MissingFencingTokenOnMutating {
            return Ok(CasOutput::ServeHit(build_cas_serve_hit_output(
                Default::default(),
            )));
        }
        Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
            committed_artifact,
            cache_policy_report: report,
            settled_fencing_token: token,
        }))
    }
}
