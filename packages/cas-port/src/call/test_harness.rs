//! Private `#[cfg(test)]` stateful `ICasPort` test double with configurable fault injection for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter};
use std::sync::{Arc, Mutex, PoisonError};

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleRootParams,
    MerkleOutboardProduct, MerkleRootProduct, MerkleRootView, MerkleVerifiedSliceProduct,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasIdentifier, CasIndependentCiphertextGuarantee, CasInputSlotName,
    CasLocalHitBoundaryGuarantee, CasOperationKind, CasProjectPinId, CasQuotaFormDescriptor,
    CasRootFormDescriptor, CasZeroSymlinkGuarantee,
};
use crate::error::{
    CasError, CasIrreversibleOperationTarget, CasPostCustodyDisposition,
    CasPostCustodyMemberErrorParams, CasPreEffectDisposition, CasPreEffectMemberErrorParams,
    CasPreEffectRefusalErrorParams, CasTicketEligibleRefusalDetail,
};
use crate::port::{
    CasCachePolicyReport, CasCallFuture, CasCallPayload, CasCommitVisibility, CasCommittedArtifact,
    CasCompensateCommitOutput, CasCompensationOutcomeKind, CasEnforceQuotaEvictionOutput,
    CasFinalizeCommitOutput, CasInspectCachePolicyOutput, CasInvocationEnvelope, CasOperationInput,
    CasOutput, CasPinProjectOutput, CasPortParams, CasServeHitOutput, CasServedTarball,
    CasUnpinProjectOutput, ICasPort, build_cas_serve_hit_output,
};

use super::interface::{
    DecodedTestRoot, InternalTestDecodeRootReturn, InternalTestPortExecuteReturn,
};

/// Concrete sample error emitted by [`InMemoryTestPort`] to verify opaque member-source downcasting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestAdapterMemberError {
    pub(super) code: u32,
}

impl Display for TestAdapterMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "test_adapter_member_error(code={})", self.code)
    }
}

impl std::error::Error for TestAdapterMemberError {}

/// Configurable fault-injection modes driving every producer and consumer contract check violation in unit tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum PortFaultMode {
    Normal,
    FailPreEffectMember { code: u32 },
    FailPostCustodyMember { code: u32 },
    WrongOperationOutput,
    WrongSlotFormsOutput,
    MissingFencingTokenOnMutating,
    ProvisionalOnFinalizeReceiptViolation,
    CorruptServedTarballLength,
    OmitPinFromResolvingSet,
    DropSingleUseTicketOnRefusal,
    AcceptMalformedEncoding,
    ServeMismatchedStream,
    AcceptOutsideTarballCeiling,
}

#[derive(Clone)]
pub(super) struct StoredTarballEntry {
    pub(super) committed_root: MerkleRootProduct,
    pub(super) verified_root: CtMerkle512Root,
    pub(super) root_form: CasRootFormDescriptor,
    pub(super) tarball_outboard: MerkleOutboardProduct,
    pub(super) tarball_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) tarball_byte_length: u64,
    pub(super) visibility: CasCommitVisibility,
    pub(super) pins: BTreeSet<CasProjectPinId>,
}

pub(super) struct PortInnerState {
    pub(super) entries: BTreeMap<CtMerkle512Root, StoredTarballEntry>,
    pub(super) next_token: FencingToken,
    pub(super) hit_count: u64,
    pub(super) miss_count: u64,
    pub(super) invocations: u64,
    pub(super) resume_invocations: u64,
    pub(super) last_fencing_token_seen: Option<FencingToken>,
}

pub(super) struct InMemoryTestPort {
    pub(super) fault_mode: PortFaultMode,
    state: Mutex<PortInnerState>,
}

pub(super) struct SharedTestPort {
    pub(super) spy: Arc<InMemoryTestPort>,
    pub(super) port: Box<dyn ICasPort>,
}

impl InMemoryTestPort {
    pub(super) fn new(fault_mode: PortFaultMode) -> Self {
        Self {
            fault_mode,
            state: Mutex::new(PortInnerState {
                entries: BTreeMap::new(),
                next_token: FencingToken::initial(),
                hit_count: 0,
                miss_count: 0,
                invocations: 0,
                resume_invocations: 0,
                last_fencing_token_seen: None,
            }),
        }
    }

    pub(super) fn shared(fault_mode: PortFaultMode) -> SharedTestPort {
        let port = Arc::new(Self::new(fault_mode));
        SharedTestPort {
            spy: Arc::clone(&port),
            port: Box::new(ArcTestPortProxy {
                inner: Arc::clone(&port),
            }),
        }
    }

    pub(super) fn invocation_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .invocations
    }

    pub(super) fn resume_invocation_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .resume_invocations
    }

    pub(super) fn last_fencing_token_seen(&self) -> Option<FencingToken> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_fencing_token_seen
    }

    pub(super) fn take_token(state: &mut PortInnerState) -> FencingToken {
        let current = state.next_token;
        state.next_token = current.advance().unwrap_or(current);
        current
    }

    pub(super) fn build_policy_report(
        state: &PortInnerState,
        params: CasPortParams,
        exposes_warnings: bool,
    ) -> CasCachePolicyReport {
        let mut retained_bytes = 0_u64;
        let mut pinned_count = 0_u64;
        let mut pinned_bytes = 0_u64;
        let mut active_pins = 0_u64;
        for entry in state.entries.values() {
            retained_bytes = retained_bytes.saturating_add(entry.tarball_byte_length);
            if !entry.pins.is_empty() {
                pinned_count = pinned_count.saturating_add(1);
                pinned_bytes = pinned_bytes.saturating_add(entry.tarball_byte_length);
                active_pins =
                    active_pins.saturating_add(u64::try_from(entry.pins.len()).unwrap_or(u64::MAX));
            }
        }
        let unpinned_bytes = retained_bytes.saturating_sub(pinned_bytes);
        let headroom = match params.plan_params.quota_form {
            CasQuotaFormDescriptor::UnboundedRetention => None,
            CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
                Some(max_retained_bytes.get().saturating_sub(retained_bytes))
            }
        };
        let exposes_eviction_warnings = exposes_warnings
            || matches!(
                params.plan_params.eviction_form,
                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
            );
        CasCachePolicyReport {
            quota_form: params.plan_params.quota_form,
            eviction_form: params.plan_params.eviction_form,
            symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
            ciphertext_isolation:
                CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
            exposes_eviction_warnings,
            retained_artifact_count: u64::try_from(state.entries.len()).unwrap_or(u64::MAX),
            retained_plaintext_bytes: retained_bytes,
            available_quota_headroom_bytes: headroom,
            pinned_artifact_count: pinned_count,
            pinned_plaintext_bytes: pinned_bytes,
            unpinned_evictable_bytes: unpinned_bytes,
            active_project_pin_count: active_pins,
            evicted_artifact_count: 0,
            evicted_plaintext_bytes: 0,
            hit_count: state.hit_count,
            miss_count: state.miss_count,
            cross_project_shared_artifact_count: 0,
            cross_project_reuse_count: 0,
            eviction_warnings: Vec::new(),
        }
    }

    pub(super) fn decode_root(product: &MerkleRootProduct) -> InternalTestDecodeRootReturn {
        let root_form =
            CasRootFormDescriptor::try_from_merkle_root_form(product.form()).map_err(|_| {
                Box::new(
                    CasTicketEligibleRefusalDetail::NonPlaintextPublicRootRejected {
                        actual_form: product.form(),
                    },
                )
            })?;
        let decoded = product
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: root_form.into_merkle_root_form(),
            })
            .map_err(|_| {
                Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TargetRoot,
                })
            })?;
        let root = match decoded.view {
            MerkleRootView::PlaintextPublic { root } => root,
            MerkleRootView::PlaintextKeyed { .. }
            | MerkleRootView::PlaintextAbsent
            | MerkleRootView::Ciphertext { .. }
            | MerkleRootView::Sidecar { .. }
            | MerkleRootView::ClaimSet { .. } => {
                return Err(Box::new(
                    CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::TargetRoot,
                    },
                ));
            }
        };
        let verified = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
            bytes: root.to_bytes(),
        })
        .map_err(|_| {
            Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                expected_slot: CasInputSlotName::TargetRoot,
            })
        })?;
        Ok(DecodedTestRoot {
            root_form,
            verified_root: verified,
        })
    }

    pub(super) fn refusal_error(
        &self,
        operation: CasOperationKind,
        detail: CasTicketEligibleRefusalDetail,
        ticket: Option<SingleUseWrapper>,
    ) -> Box<CasError> {
        let ticket = if self.fault_mode == PortFaultMode::DropSingleUseTicketOnRefusal {
            None
        } else {
            ticket
        };
        Box::new(CasError::from_pre_effect_refusal(
            CasPreEffectRefusalErrorParams {
                disposition: CasPreEffectDisposition::ValueRefusal,
                operation,
                member: Some(CasIdentifier::Filesystem),
                detail,
                unconsumed_single_use_ticket: ticket,
            },
        ))
    }

    fn execute(
        &self,
        params: CasPortParams,
        payload: CasCallPayload,
    ) -> InternalTestPortExecuteReturn {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.invocations = state.invocations.saturating_add(1);
        state.last_fencing_token_seen = payload.recovery_fencing_token;

        match self.fault_mode {
            PortFaultMode::FailPreEffectMember { code } => {
                return Err(Box::new(CasError::from_pre_effect_member(
                    CasPreEffectMemberErrorParams {
                        disposition: CasPreEffectDisposition::PreEffectFailure,
                        operation: params.plan_params.operation,
                        member: CasIdentifier::Filesystem,
                        source: Box::new(TestAdapterMemberError { code }),
                        unconsumed_single_use_ticket: payload.into_unconsumed_single_use_ticket(),
                    },
                )));
            }
            PortFaultMode::FailPostCustodyMember { code } => {
                let target = match params.plan_params.operation {
                    CasOperationKind::CommitArtifact => CasIrreversibleOperationTarget::Primary(
                        crate::declaration::CasPrimaryIrreversibleOperationKind::CommitArtifact,
                    ),
                    CasOperationKind::PinProject => CasIrreversibleOperationTarget::Primary(
                        crate::declaration::CasPrimaryIrreversibleOperationKind::PinProject,
                    ),
                    CasOperationKind::UnpinProject => CasIrreversibleOperationTarget::Primary(
                        crate::declaration::CasPrimaryIrreversibleOperationKind::UnpinProject,
                    ),
                    CasOperationKind::FinalizeCommit => {
                        CasIrreversibleOperationTarget::FinalizeCommit
                    }
                    CasOperationKind::CompensateCommit => {
                        CasIrreversibleOperationTarget::CompensateCommit
                    }
                    CasOperationKind::EnforceQuotaEviction
                    | CasOperationKind::ServeHit
                    | CasOperationKind::InspectCachePolicy => {
                        CasIrreversibleOperationTarget::EnforceQuotaEviction
                    }
                };
                return Err(Box::new(CasError::from_post_custody_member(
                    CasPostCustodyMemberErrorParams {
                        disposition: CasPostCustodyDisposition::SettledPostEffectFailure,
                        operation: target,
                        member: CasIdentifier::Filesystem,
                        source: Box::new(TestAdapterMemberError { code }),
                    },
                )));
            }
            PortFaultMode::Normal
            | PortFaultMode::WrongOperationOutput
            | PortFaultMode::WrongSlotFormsOutput
            | PortFaultMode::MissingFencingTokenOnMutating
            | PortFaultMode::ProvisionalOnFinalizeReceiptViolation
            | PortFaultMode::CorruptServedTarballLength
            | PortFaultMode::OmitPinFromResolvingSet
            | PortFaultMode::DropSingleUseTicketOnRefusal
            | PortFaultMode::AcceptMalformedEncoding
            | PortFaultMode::ServeMismatchedStream
            | PortFaultMode::AcceptOutsideTarballCeiling => {}
        }

        let input = match payload.envelope {
            CasInvocationEnvelope::Fresh(boxed_input) => *boxed_input,
            CasInvocationEnvelope::ResumeByKey => return Self::handle_resume(&mut state, params),
        };

        let ticket = input.single_use_ticket;
        match input.operation_input {
            CasOperationInput::CommitArtifact(commit) => {
                self.handle_commit(&mut state, params, commit, ticket)
            }
            CasOperationInput::FinalizeCommit(fin) => {
                let DecodedTestRoot {
                    root_form,
                    verified_root,
                } = match Self::decode_root(&fin.target_root) {
                    Ok(pair) => pair,
                    Err(detail) => {
                        return Err(self.refusal_error(
                            CasOperationKind::FinalizeCommit,
                            *detail,
                            ticket,
                        ));
                    }
                };
                let (tarball_byte_length, active_pin_count) =
                    if let Some(entry) = state.entries.get_mut(&verified_root) {
                        entry.visibility = CasCommitVisibility::ServeableFinalized;
                        (
                            entry.tarball_byte_length,
                            u64::try_from(entry.pins.len()).unwrap_or(u64::MAX),
                        )
                    } else {
                        return Err(self.refusal_error(
                            CasOperationKind::FinalizeCommit,
                            CasTicketEligibleRefusalDetail::ArtifactNotFound {
                                target_root: verified_root,
                            },
                            ticket,
                        ));
                    };
                let token = Self::take_token(&mut state);
                let visibility =
                    if self.fault_mode == PortFaultMode::ProvisionalOnFinalizeReceiptViolation {
                        CasCommitVisibility::ProvisionalAwaitingFinalizer
                    } else {
                        CasCommitVisibility::ServeableFinalized
                    };
                Ok(CasOutput::FinalizeCommit(CasFinalizeCommitOutput {
                    committed_artifact: CasCommittedArtifact {
                        committed_root: fin.target_root,
                        verified_root,
                        root_form,
                        tarball_byte_length,
                        commit_visibility: visibility,
                        deduplicated_existing: false,
                        active_pin_count,
                    },
                    settled_fencing_token: token,
                }))
            }
            CasOperationInput::CompensateCommit(comp) => {
                let DecodedTestRoot { verified_root, .. } =
                    match Self::decode_root(&comp.target_root) {
                        Ok(pair) => pair,
                        Err(detail) => {
                            return Err(self.refusal_error(
                                CasOperationKind::CompensateCommit,
                                *detail,
                                ticket,
                            ));
                        }
                    };
                let disposition = match state.entries.remove(&verified_root) {
                    Some(_) => CasCompensationOutcomeKind::ProvisionalRemoved,
                    None => CasCompensationOutcomeKind::AlreadyAbsentOrCompensated,
                };
                let token = Self::take_token(&mut state);
                Ok(CasOutput::CompensateCommit(CasCompensateCommitOutput {
                    compensated_root: verified_root,
                    disposition,
                    settled_fencing_token: token,
                }))
            }
            CasOperationInput::ServeHit(serve) => {
                let DecodedTestRoot { verified_root, .. } =
                    match Self::decode_root(&serve.target_root) {
                        Ok(pair) => pair,
                        Err(detail) => {
                            if self.fault_mode == PortFaultMode::AcceptMalformedEncoding {
                                return Ok(CasOutput::ServeHit(build_cas_serve_hit_output(
                                    Default::default(),
                                )));
                            }
                            return Err(self.refusal_error(
                                CasOperationKind::ServeHit,
                                *detail,
                                ticket,
                            ));
                        }
                    };
                if let Some(entry) = state.entries.get(&verified_root).cloned()
                    && entry.visibility == CasCommitVisibility::ServeableFinalized
                {
                    state.hit_count = state.hit_count.saturating_add(1);
                    if self.fault_mode == PortFaultMode::CorruptServedTarballLength {
                        return Ok(CasOutput::ServeHit(build_cas_serve_hit_output(
                            Default::default(),
                        )));
                    }
                    return Ok(CasOutput::ServeHit(CasServeHitOutput {
                        served_tarball: CasServedTarball {
                            committed_root: entry.committed_root,
                            verified_root: entry.verified_root,
                            root_form: entry.root_form,
                            tarball_outboard: entry.tarball_outboard,
                            tarball_slices: entry.tarball_slices,
                            tarball_byte_length: entry.tarball_byte_length,
                            hit_access_boundary:
                                CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                            symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
                        },
                    }));
                }
                state.miss_count = state.miss_count.saturating_add(1);
                Err(self.refusal_error(
                    CasOperationKind::ServeHit,
                    CasTicketEligibleRefusalDetail::ArtifactNotFound {
                        target_root: verified_root,
                    },
                    ticket,
                ))
            }
            CasOperationInput::PinProject(pin) => {
                let DecodedTestRoot {
                    root_form,
                    verified_root,
                } = match Self::decode_root(&pin.target_root) {
                    Ok(pair) => pair,
                    Err(detail) => {
                        return Err(self.refusal_error(
                            CasOperationKind::PinProject,
                            *detail,
                            ticket,
                        ));
                    }
                };
                let pin_id = pin.pin_slot.project_pin_id.expect("pre-decode checked");
                let resolving = if let Some(entry) = state.entries.get_mut(&verified_root) {
                    entry.pins.insert(pin_id);
                    entry.pins.clone()
                } else {
                    BTreeSet::from([pin_id])
                };
                let token = Self::take_token(&mut state);
                let resolving_projects =
                    if self.fault_mode == PortFaultMode::OmitPinFromResolvingSet {
                        let mut broken = resolving;
                        broken.remove(&pin_id);
                        broken
                    } else {
                        resolving
                    };
                Ok(CasOutput::PinProject(CasPinProjectOutput {
                    committed_root: pin.target_root,
                    verified_root,
                    root_form,
                    project_pin_id: pin_id,
                    resolving_projects,
                    settled_fencing_token: token,
                }))
            }
            CasOperationInput::UnpinProject(unpin) => {
                let DecodedTestRoot {
                    root_form,
                    verified_root,
                } = match Self::decode_root(&unpin.target_root) {
                    Ok(pair) => pair,
                    Err(detail) => {
                        return Err(self.refusal_error(
                            CasOperationKind::UnpinProject,
                            *detail,
                            ticket,
                        ));
                    }
                };
                let pin_id = unpin.pin_slot.project_pin_id.expect("pre-decode checked");
                let resolving = if let Some(entry) = state.entries.get_mut(&verified_root) {
                    entry.pins.remove(&pin_id);
                    entry.pins.clone()
                } else {
                    BTreeSet::new()
                };
                let token = Self::take_token(&mut state);
                Ok(CasOutput::UnpinProject(CasUnpinProjectOutput {
                    committed_root: unpin.target_root,
                    verified_root,
                    root_form,
                    project_pin_id: pin_id,
                    resolving_projects: resolving,
                    settled_fencing_token: token,
                }))
            }
            CasOperationInput::EnforceQuotaEviction(_evict) => {
                let token = Self::take_token(&mut state);
                let report = Self::build_policy_report(&state, params, false);
                Ok(CasOutput::EnforceQuotaEviction(
                    CasEnforceQuotaEvictionOutput {
                        cache_policy_report: report,
                        settled_fencing_token: token,
                    },
                ))
            }
            CasOperationInput::InspectCachePolicy(_inspect) => {
                let report = Self::build_policy_report(&state, params, false);
                Ok(CasOutput::InspectCachePolicy(CasInspectCachePolicyOutput {
                    cache_policy_report: report,
                }))
            }
        }
    }
}

struct ArcTestPortProxy {
    inner: Arc<InMemoryTestPort>,
}

impl ICasPort for ArcTestPortProxy {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let outcome = self.inner.execute(params, payload).map_err(|boxed| *boxed);
        Box::pin(async move { outcome })
    }
}

impl ICasPort for InMemoryTestPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let outcome = self.execute(params, payload).map_err(|boxed| *boxed);
        Box::pin(async move { outcome })
    }
}
