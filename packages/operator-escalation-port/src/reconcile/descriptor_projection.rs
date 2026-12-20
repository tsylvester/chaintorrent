//! Exhaustive [`EscalationUpstreamDescriptorBindings`] projection, conflict-refusing merge, and store output arm extractors for [`super`].

use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::port::{IdempotencyStoreOutput, LapsedStageLeaseSummary};
use protocol_products::deployment_identity::{EntitlementId, PrincipalId};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitment;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleRootForm,
};

use crate::acceptance::EscalationUpstreamDescriptorBindings;
use crate::declaration::{
    ContentCommitmentAnchor, EscalationProtocolProfile, EscalationReplayWitness,
    OperatorEscalationAlertView, ProtocolEscalationAnchor,
};

use super::interface::{
    EscalationDescriptorConflictField, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileProtocolError,
};
use super::interface_outcomes::{
    InternalListedStoreOutputReturn, InternalMergeBindingsReturn, InternalMergedFieldReturn,
    InternalResumedStoreOutputReturn, InternalSettledStoreOutputReturn,
    ProjectedReplayWitnessForms,
};

pub(super) const fn empty_upstream_bindings() -> EscalationUpstreamDescriptorBindings {
    EscalationUpstreamDescriptorBindings {
        key_scope_kind: None,
        durable_job_state: None,
        custodied_secret_form: None,
        custodied_single_use_form: None,
        content_commitment_root_form: None,
        caip2_namespace: None,
        principal_form: None,
        entitlement_form: None,
        handshake_key_commitment_form: None,
        credential_form: None,
        signed_intent_form: None,
        claim_voucher_form: None,
    }
}

const fn project_content_commitment_root_form(anchor: ContentCommitmentAnchor) -> MerkleRootForm {
    let scheme_id = anchor.merkle_root.scheme_id();
    match (anchor.object_role, scheme_id) {
        (MerkleObjectRole::Plaintext, CommitmentSchemeId::CtMerkle512_4kV1) => {
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }
        }
        (MerkleObjectRole::Plaintext, CommitmentSchemeId::Blake3Bao1k) => {
            MerkleRootForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::FieldFrame,
            }
        }
        (MerkleObjectRole::Ciphertext, scheme) => MerkleRootForm::Ciphertext {
            scheme_id: scheme,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        (MerkleObjectRole::Sidecar, scheme) => MerkleRootForm::Sidecar {
            scheme_id: scheme,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        (
            MerkleObjectRole::ClaimSet,
            CommitmentSchemeId::CtMerkle512_4kV1 | CommitmentSchemeId::Blake3Bao1k,
        ) => MerkleRootForm::ClaimSet {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    }
}

const fn project_replay_witness_forms(
    namespace: Caip2ChainNamespace,
    witness: Option<EscalationReplayWitness>,
) -> ProjectedReplayWitnessForms {
    match witness {
        Some(EscalationReplayWitness::AccountIntent { .. }) => {
            let intent_form = match namespace {
                Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
                Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
            };
            ProjectedReplayWitnessForms {
                signed_intent_form: Some(intent_form),
                claim_voucher_form: None,
            }
        }
        Some(EscalationReplayWitness::EscrowClaimVoucher { .. }) => {
            let voucher_form = match namespace {
                Caip2ChainNamespace::Eip155 => ClaimVoucherFormDescriptor::BaseDualSigned,
                Caip2ChainNamespace::ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
            };
            ProjectedReplayWitnessForms {
                signed_intent_form: None,
                claim_voucher_form: Some(voucher_form),
            }
        }
        Some(EscalationReplayWitness::AnchorKeyRotation { .. }) | None => {
            ProjectedReplayWitnessForms {
                signed_intent_form: None,
                claim_voucher_form: None,
            }
        }
    }
}

fn protocol_anchor_of_view(
    view: &OperatorEscalationAlertView,
) -> Option<&ProtocolEscalationAnchor> {
    match view {
        OperatorEscalationAlertView::HostProcessUnresolvableLease(_)
        | OperatorEscalationAlertView::HostProcessCompensationAlert(_) => None,
        OperatorEscalationAlertView::EvmProtocolUnresolvableLease(inner)
        | OperatorEscalationAlertView::ChainPqProtocolUnresolvableLease(inner) => {
            Some(&inner.protocol_anchor)
        }
        OperatorEscalationAlertView::EvmProtocolCompensationAlert(inner)
        | OperatorEscalationAlertView::ChainPqProtocolCompensationAlert(inner) => {
            Some(&inner.protocol_anchor)
        }
    }
}

pub(super) fn project_bindings_from_alert_view(
    view: &OperatorEscalationAlertView,
) -> EscalationUpstreamDescriptorBindings {
    let diagnostic = view.diagnostic();
    let mut bindings = EscalationUpstreamDescriptorBindings {
        key_scope_kind: Some(diagnostic.idempotency_key.scope_kind()),
        durable_job_state: Some(diagnostic.durable_job_state),
        custodied_secret_form: diagnostic.custodied_material.custodied_secret_form,
        custodied_single_use_form: diagnostic.custodied_material.custodied_single_use_form,
        content_commitment_root_form: diagnostic
            .custodied_material
            .content_commitment
            .map(project_content_commitment_root_form),
        caip2_namespace: None,
        principal_form: None,
        entitlement_form: None,
        handshake_key_commitment_form: None,
        credential_form: None,
        signed_intent_form: None,
        claim_voucher_form: None,
    };
    if let Some(anchor) = protocol_anchor_of_view(view) {
        let namespace = anchor.caip2_chain_id.namespace();
        let projected_witness = project_replay_witness_forms(namespace, anchor.replay_witness);
        bindings.caip2_namespace = Some(namespace);
        bindings.principal_form = anchor
            .principal_id
            .as_ref()
            .map(PrincipalId::form_descriptor);
        bindings.entitlement_form = anchor
            .entitlement_id
            .as_ref()
            .map(EntitlementId::form_descriptor);
        bindings.handshake_key_commitment_form = anchor
            .handshake_key_commitment
            .as_ref()
            .map(HandshakeKeyCommitment::form_descriptor);
        bindings.credential_form = anchor.credential_form;
        bindings.signed_intent_form = projected_witness.signed_intent_form;
        bindings.claim_voucher_form = projected_witness.claim_voucher_form;
    }
    bindings
}

pub(super) fn project_bindings_from_lapsed_summary(
    profile: EscalationProtocolProfile,
    summary: &LapsedStageLeaseSummary,
) -> EscalationUpstreamDescriptorBindings {
    let mut bindings = empty_upstream_bindings();
    bindings.key_scope_kind = Some(summary.stage_key.scope_kind());
    match profile {
        EscalationProtocolProfile::HostOnly => {}
        EscalationProtocolProfile::BaseEvm | EscalationProtocolProfile::ChainPq => {
            if let Some(dedup) = summary.deduplication_summary {
                bindings.caip2_namespace = dedup.caip2_namespace;
                bindings.principal_form = dedup.principal_form;
            }
        }
    }
    bindings
}

fn merge_field<T: Copy + Eq>(
    field_name: EscalationDescriptorConflictField,
    base: Option<T>,
    projected: Option<T>,
) -> InternalMergedFieldReturn<T> {
    match (base, projected) {
        (Some(a), Some(b)) if a != b => Err(field_name),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

pub(super) fn merge_upstream_bindings(
    caller: Option<EscalationUpstreamDescriptorBindings>,
    projected: EscalationUpstreamDescriptorBindings,
) -> InternalMergeBindingsReturn {
    let base = caller.unwrap_or_else(empty_upstream_bindings);
    Ok(EscalationUpstreamDescriptorBindings {
        key_scope_kind: merge_field(
            EscalationDescriptorConflictField::KeyScope,
            base.key_scope_kind,
            projected.key_scope_kind,
        )?,
        durable_job_state: merge_field(
            EscalationDescriptorConflictField::DurableJobState,
            base.durable_job_state,
            projected.durable_job_state,
        )?,
        custodied_secret_form: merge_field(
            EscalationDescriptorConflictField::CustodiedSecret,
            base.custodied_secret_form,
            projected.custodied_secret_form,
        )?,
        custodied_single_use_form: merge_field(
            EscalationDescriptorConflictField::CustodiedSingleUse,
            base.custodied_single_use_form,
            projected.custodied_single_use_form,
        )?,
        content_commitment_root_form: merge_field(
            EscalationDescriptorConflictField::ContentCommitmentRoot,
            base.content_commitment_root_form,
            projected.content_commitment_root_form,
        )?,
        caip2_namespace: merge_field(
            EscalationDescriptorConflictField::Caip2Namespace,
            base.caip2_namespace,
            projected.caip2_namespace,
        )?,
        principal_form: merge_field(
            EscalationDescriptorConflictField::Principal,
            base.principal_form,
            projected.principal_form,
        )?,
        entitlement_form: merge_field(
            EscalationDescriptorConflictField::Entitlement,
            base.entitlement_form,
            projected.entitlement_form,
        )?,
        handshake_key_commitment_form: merge_field(
            EscalationDescriptorConflictField::HandshakeKeyCommitment,
            base.handshake_key_commitment_form,
            projected.handshake_key_commitment_form,
        )?,
        credential_form: merge_field(
            EscalationDescriptorConflictField::Credential,
            base.credential_form,
            projected.credential_form,
        )?,
        signed_intent_form: merge_field(
            EscalationDescriptorConflictField::SignedIntent,
            base.signed_intent_form,
            projected.signed_intent_form,
        )?,
        claim_voucher_form: merge_field(
            EscalationDescriptorConflictField::ClaimVoucher,
            base.claim_voucher_form,
            projected.claim_voucher_form,
        )?,
    })
}

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn expect_lapsed_records_listed(
    output: IdempotencyStoreOutput,
) -> InternalListedStoreOutputReturn {
    match output {
        IdempotencyStoreOutput::LapsedRecordsListed(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
                    actual_operation: store_output_operation_kind(&other),
                },
            )))
        }
    }
}

pub(super) fn expect_stage_resumed_or_replay(
    output: IdempotencyStoreOutput,
) -> InternalResumedStoreOutputReturn {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                    actual_operation: store_output_operation_kind(&other),
                },
            )))
        }
    }
}

pub(super) fn expect_stage_outcome_settled(
    output: IdempotencyStoreOutput,
) -> InternalSettledStoreOutputReturn {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(resp) => Ok(resp),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => {
            Err(Box::new(OperatorEscalationReconcileErrorReturn::Protocol(
                OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                    expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                    actual_operation: store_output_operation_kind(&other),
                },
            )))
        }
    }
}
