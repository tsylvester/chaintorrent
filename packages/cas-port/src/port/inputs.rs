//! Implementations of pin-slot relation checks, commit-provenance projections, operation-input projections, `CasInput::verify_pre_decode_receipt`, `CasInvocationEnvelope`, and `CasCallPayload::validate_execution_context` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, StageIdempotencyKeyNarrowing,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::merkle_commitment::MerkleVerifiedSliceForm;

use crate::declaration::{
    CasCommitProvenanceForm, CasInputSlotForms, CasInputSlotName, CasOperationKind,
    CasPinFormDescriptor, CasReadOnlyOperationKind,
};
use crate::error::CasTicketEligibleRefusalDetail;

use super::interface::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput,
    CasExecutionContextCheckReturn, CasInput, CasInvocationEnvelope, CasInvocationEnvelopeKind,
    CasOperationInput, CasPreDecodeReceiptCheckReturn, CasPreEffectContextRefusal,
    CasProjectPinSlot, CasValidateExecutionContextParams, CasVerifyPreDecodeReceiptParams,
    MAX_CAS_COMMIT_SLICE_COUNT,
};

const fn discriminating_slot_for_operation(operation: CasOperationKind) -> CasInputSlotName {
    match operation {
        CasOperationKind::CommitArtifact
        | CasOperationKind::FinalizeCommit
        | CasOperationKind::CompensateCommit
        | CasOperationKind::ServeHit => CasInputSlotName::TargetRoot,
        CasOperationKind::PinProject | CasOperationKind::UnpinProject => {
            CasInputSlotName::ProjectPin
        }
        CasOperationKind::EnforceQuotaEviction | CasOperationKind::InspectCachePolicy => {
            CasInputSlotName::SingleUseTicket
        }
    }
}

impl CasProjectPinSlot {
    /// Checks `CasCrossSlotRelation::LiveProjectPinCarriesNonZeroProjectId` (`None` on `Unpinned`, `Some` on `LiveProjectPinned` and `LiveProjectUnpin`, `PR-05`).
    #[must_use]
    pub const fn satisfies_project_id_relation(self) -> bool {
        match self.pin_form {
            CasPinFormDescriptor::Unpinned => self.project_pin_id.is_none(),
            CasPinFormDescriptor::LiveProjectPinned | CasPinFormDescriptor::LiveProjectUnpin => {
                self.project_pin_id.is_some()
            }
        }
    }
}

impl CasCommitProvenanceInput {
    /// Projects the closed [`CasCommitProvenanceForm`] descriptor without exposing private deployment encoding bytes.
    #[must_use]
    pub const fn form(&self) -> CasCommitProvenanceForm {
        match self {
            Self::PublicUpstreamIngest => CasCommitProvenanceForm::PublicUpstreamIngest,
            Self::AuthorizedCiphertextDecryption {
                deployment_id,
                reauthorizable_after_eviction,
            } => CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                deployment_id_form: deployment_id.form_descriptor(),
                reauthorizable_after_eviction: *reauthorizable_after_eviction,
            },
        }
    }

    /// Borrows the optional [`DeploymentId`] (`Some` exclusively on `AuthorizedCiphertextDecryption`).
    #[must_use]
    pub const fn deployment_id(&self) -> Option<&DeploymentId> {
        match self {
            Self::PublicUpstreamIngest => None,
            Self::AuthorizedCiphertextDecryption { deployment_id, .. } => Some(deployment_id),
        }
    }

    /// Returns `true` exclusively on `AuthorizedCiphertextDecryption { reauthorizable_after_eviction: false, .. }` (`PR-05`).
    #[must_use]
    pub const fn requires_non_reauthorizable_eviction_warning(&self) -> bool {
        match self {
            Self::PublicUpstreamIngest => false,
            Self::AuthorizedCiphertextDecryption {
                reauthorizable_after_eviction,
                ..
            } => !*reauthorizable_after_eviction,
        }
    }
}

impl CasCommitArtifactInput {
    /// Projects the `TarballVerifiedSlice` slot form: `None` if empty, the first slice form disagreeing with `PlaintextPublic { codec_kind: target_root.form().codec_kind() }` if heterogeneous, else that uniform `PlaintextPublic` form (`PR-04`).
    #[must_use]
    pub fn projected_verified_slice_form(&self) -> Option<MerkleVerifiedSliceForm> {
        if self.tarball_slices.is_empty() {
            return None;
        }
        let expected = MerkleVerifiedSliceForm::PlaintextPublic {
            codec_kind: self.target_root.form().codec_kind(),
        };
        for slice in &self.tarball_slices {
            let actual = slice.form();
            if actual != expected {
                return Some(actual);
            }
        }
        Some(expected)
    }
}

impl CasOperationInput {
    /// Projects the governing [`CasOperationKind`] via exhaustive eight-arm match.
    #[must_use]
    pub const fn operation_kind(&self) -> CasOperationKind {
        match self {
            Self::CommitArtifact(_) => CasOperationKind::CommitArtifact,
            Self::FinalizeCommit(_) => CasOperationKind::FinalizeCommit,
            Self::CompensateCommit(_) => CasOperationKind::CompensateCommit,
            Self::ServeHit(_) => CasOperationKind::ServeHit,
            Self::PinProject(_) => CasOperationKind::PinProject,
            Self::UnpinProject(_) => CasOperationKind::UnpinProject,
            Self::EnforceQuotaEviction(_) => CasOperationKind::EnforceQuotaEviction,
            Self::InspectCachePolicy(_) => CasOperationKind::InspectCachePolicy,
        }
    }
}

impl CasInput {
    /// Projects the governing [`CasOperationKind`] of `self.operation_input`.
    #[must_use]
    pub const fn operation_kind(&self) -> CasOperationKind {
        self.operation_input.operation_kind()
    }

    /// Projects the optional [`SingleUseFormDescriptor`] of `self.single_use_ticket` without exposing payload bytes.
    #[must_use]
    pub const fn single_use_ticket_form(&self) -> Option<SingleUseFormDescriptor> {
        match &self.single_use_ticket {
            Some(ticket) => Some(ticket.form_descriptor()),
            None => None,
        }
    }

    /// Projects the exact six-slot [`CasInputSlotForms`] bundle without decoding product encodings or consuming `self`.
    #[must_use]
    pub fn input_slot_forms(&self) -> CasInputSlotForms {
        let single_use_ticket_form = self.single_use_ticket_form();
        match &self.operation_input {
            CasOperationInput::CommitArtifact(commit) => CasInputSlotForms {
                target_root_form: Some(commit.target_root.form()),
                tarball_outboard_form: Some(commit.tarball_outboard.form()),
                tarball_verified_slice_form: commit.projected_verified_slice_form(),
                commit_provenance_form: Some(commit.commit_provenance.form()),
                project_pin_form: Some(commit.pin_slot.pin_form),
                single_use_ticket_form,
            },
            CasOperationInput::FinalizeCommit(finalize) => CasInputSlotForms {
                target_root_form: Some(finalize.target_root.form()),
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form,
            },
            CasOperationInput::CompensateCommit(compensate) => CasInputSlotForms {
                target_root_form: Some(compensate.target_root.form()),
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form,
            },
            CasOperationInput::ServeHit(serve) => CasInputSlotForms {
                target_root_form: Some(serve.target_root.form()),
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form,
            },
            CasOperationInput::PinProject(pin) => CasInputSlotForms {
                target_root_form: Some(pin.target_root.form()),
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: Some(pin.pin_slot.pin_form),
                single_use_ticket_form,
            },
            CasOperationInput::UnpinProject(unpin) => CasInputSlotForms {
                target_root_form: Some(unpin.target_root.form()),
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: Some(unpin.pin_slot.pin_form),
                single_use_ticket_form,
            },
            CasOperationInput::EnforceQuotaEviction(_)
            | CasOperationInput::InspectCachePolicy(_) => CasInputSlotForms {
                target_root_form: None,
                tarball_outboard_form: None,
                tarball_verified_slice_form: None,
                commit_provenance_form: None,
                project_pin_form: None,
                single_use_ticket_form,
            },
        }
    }

    /// Consumes `self` and moves out any carried unconsumed [`SingleUseWrapper`] intact.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.single_use_ticket
    }

    /// Validates operation alignment, non-secret `SingleUseWrapper` confidentiality (`PR-04`), commit slice bounds, and per-operation `CasProjectPinSlot` invariants (`PR-05`) ahead of product decoding without consuming `self`.
    pub fn verify_pre_decode_receipt(
        &self,
        params: CasVerifyPreDecodeReceiptParams,
    ) -> CasPreDecodeReceiptCheckReturn {
        if self.operation_kind() != params.expected_operation {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: discriminating_slot_for_operation(params.expected_operation),
                },
            ));
        }
        if let Some(ticket_form) = self.single_use_ticket_form()
            && let Some(secret_form) = ticket_form.secret_form()
        {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::SecretMaterialForbiddenInPlaintextCas {
                    secret_form,
                },
            ));
        }
        match &self.operation_input {
            CasOperationInput::CommitArtifact(commit) => {
                if commit.tarball_slices.is_empty()
                    || commit.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT
                {
                    return Err(Box::new(
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::TarballVerifiedSlice,
                        },
                    ));
                }
                if !commit.pin_slot.satisfies_project_id_relation()
                    || matches!(
                        commit.pin_slot.pin_form,
                        CasPinFormDescriptor::LiveProjectUnpin
                    )
                {
                    return Err(Box::new(
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::ProjectPin,
                        },
                    ));
                }
            }
            CasOperationInput::PinProject(pin) => {
                if !pin.pin_slot.satisfies_project_id_relation()
                    || !matches!(
                        pin.pin_slot.pin_form,
                        CasPinFormDescriptor::LiveProjectPinned
                    )
                {
                    return Err(Box::new(
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::ProjectPin,
                        },
                    ));
                }
            }
            CasOperationInput::UnpinProject(unpin) => {
                if !unpin.pin_slot.satisfies_project_id_relation()
                    || !matches!(
                        unpin.pin_slot.pin_form,
                        CasPinFormDescriptor::LiveProjectUnpin
                    )
                {
                    return Err(Box::new(
                        CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                            expected_slot: CasInputSlotName::ProjectPin,
                        },
                    ));
                }
            }
            CasOperationInput::FinalizeCommit(_)
            | CasOperationInput::CompensateCommit(_)
            | CasOperationInput::ServeHit(_)
            | CasOperationInput::EnforceQuotaEviction(_)
            | CasOperationInput::InspectCachePolicy(_) => {}
        }
        Ok(self.input_slot_forms())
    }
}

impl CasInvocationEnvelope {
    /// Classifies this envelope as [`CasInvocationEnvelopeKind::Fresh`] or [`CasInvocationEnvelopeKind::ResumeByKey`].
    #[must_use]
    pub const fn kind(&self) -> CasInvocationEnvelopeKind {
        match self {
            Self::Fresh(_) => CasInvocationEnvelopeKind::Fresh,
            Self::ResumeByKey => CasInvocationEnvelopeKind::ResumeByKey,
        }
    }

    /// Borrows the inner [`CasInput`] when this envelope is `Fresh`, or `None` on `ResumeByKey`.
    #[must_use]
    pub const fn as_fresh(&self) -> Option<&CasInput> {
        match self {
            Self::Fresh(input) => Some(&**input),
            Self::ResumeByKey => None,
        }
    }

    /// Consumes `self` and moves out any carried unconsumed [`SingleUseWrapper`] (`None` on `ResumeByKey`).
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        match self {
            Self::Fresh(input) => (*input).into_unconsumed_single_use_ticket(),
            Self::ResumeByKey => None,
        }
    }
}

impl CasCallPayload {
    /// Consumes `self` and moves out any carried unconsumed [`SingleUseWrapper`] intact.
    #[must_use]
    pub fn into_unconsumed_single_use_ticket(self) -> Option<SingleUseWrapper> {
        self.envelope.into_unconsumed_single_use_ticket()
    }

    /// Narrows `self.idempotency_key` to an admitted `ExecutionStageIdempotencyKey` and refuses `SagaRun` keys, unadmitted execution scopes, read-only `ResumeByKey`, and read-only fencing tokens without consuming `self`.
    pub fn validate_execution_context(
        &self,
        params: CasValidateExecutionContextParams<'_>,
    ) -> CasExecutionContextCheckReturn {
        let exec_key = match self.idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(saga_key) => {
                return Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
                    CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                        actual_scope: saga_key.scope_kind(),
                    },
                )));
            }
            StageIdempotencyKeyNarrowing::Execution(exec_key) => exec_key,
        };
        let read_only_op = match params.operation_declaration.operation() {
            CasOperationKind::ServeHit => Some(CasReadOnlyOperationKind::ServeHit),
            CasOperationKind::InspectCachePolicy => {
                Some(CasReadOnlyOperationKind::InspectCachePolicy)
            }
            CasOperationKind::CommitArtifact
            | CasOperationKind::FinalizeCommit
            | CasOperationKind::CompensateCommit
            | CasOperationKind::PinProject
            | CasOperationKind::UnpinProject
            | CasOperationKind::EnforceQuotaEviction => None,
        };
        match read_only_op {
            Some(operation) => {
                match exec_key.execution_scope_kind() {
                    ExecutionIdempotencyScopeKind::StageExecution
                    | ExecutionIdempotencyScopeKind::InnerFamilyCall => {}
                    ExecutionIdempotencyScopeKind::SagaCompensation
                    | ExecutionIdempotencyScopeKind::SagaFinalizer => {
                        return Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
                            CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                                actual_scope: exec_key.scope_kind(),
                            },
                        )));
                    }
                }
                match self.envelope.kind() {
                    CasInvocationEnvelopeKind::Fresh => {}
                    CasInvocationEnvelopeKind::ResumeByKey => {
                        return Err(Box::new(CasPreEffectContextRefusal::ReadOnlyResume {
                            operation,
                        }));
                    }
                }
                if self.recovery_fencing_token.is_some() {
                    return Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
                        CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                            actual_scope: exec_key.scope_kind(),
                        },
                    )));
                }
                Ok(exec_key)
            }
            None => {
                if !params
                    .operation_declaration
                    .admitted_execution_scopes()
                    .contains(&exec_key.execution_scope_kind())
                {
                    return Err(Box::new(CasPreEffectContextRefusal::TicketEligible(
                        CasTicketEligibleRefusalDetail::InvalidIdempotencyScope {
                            actual_scope: exec_key.scope_kind(),
                        },
                    )));
                }
                Ok(exec_key)
            }
        }
    }
}
