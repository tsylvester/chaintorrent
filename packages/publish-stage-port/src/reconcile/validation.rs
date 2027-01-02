//! Exhaustive refusal-slot mapping, output-form construction, store error/variant translation, settlement envelope validation, and single-use custody extraction for [`super::dispatch`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementFactKind, OutputSlotCustodyMode,
    SettlementOutcomeEnvelope, SettlementOutcomeNarrowing, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyStoreOperationKind, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
};
use idempotency_store_port::port::{
    IdempotencyStoreOutput, StageOutcomeSettledResponse, StageResumeDecision,
};

use crate::acceptance::PublishStageCompositionRefusal;
use crate::declaration::{
    PublishStageInputForms, PublishStageInputSlotRole, PublishStageOperationKind,
    PublishStageOutputForms,
};
use crate::error::{
    AmbiguousLiveLeaseConflictErrorParams, PostEffectMemberErrorParams, PreEffectMemberErrorParams,
    PreEffectRefusalErrorParams, PublishStageError, PublishStageFailedCapability,
    PublishStagePostEffectDisposition, PublishStagePreEffectDisposition,
    PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction,
    PublishStageSettledOrValueDisposition, PublishStageSettledRefusalDetail,
    SettledRefusalErrorParams,
};
use crate::port::PublishStageOutput;

use super::interface::{
    ExpectedOutputSlotAndForm, PublishStageReconcileProtocolError,
    PublishStageReconciledOutputPayload, ReconciledDerivePublisherKeysCustody,
    SplitSettlementOutput,
};

pub(super) struct OutputRecordValidationContext<'a> {
    pub(super) operation: PublishStageOperationKind,
    pub(super) namespace: &'a IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) active_fencing_token: FencingToken,
    pub(super) recorded_fingerprint: InputFingerprint,
    pub(super) recorded_deduplication: &'a Option<ServiceDeduplicationIdentity>,
    pub(super) expected_output_slot: OutcomeOutputSlotDeclaration,
    pub(super) expected_output_outcome_form: &'a IdempotencyOutcomeRecordForm,
}

pub(super) const fn map_composition_refusal_slot(
    refusal: &PublishStageCompositionRefusal,
) -> PublishStageInputSlotRole {
    match refusal {
        PublishStageCompositionRefusal::ContentTermsFormNotAccepted { .. }
        | PublishStageCompositionRefusal::ContentTermsFormMismatch { .. }
        | PublishStageCompositionRefusal::UnexpectedPaymentAssetForZeroPriceTier { .. }
        | PublishStageCompositionRefusal::MissingPaymentAssetForPricedTier { .. }
        | PublishStageCompositionRefusal::NonCaip19PaymentAssetRefused { .. } => {
            PublishStageInputSlotRole::ContentTerms
        }
        PublishStageCompositionRefusal::ChainNamespaceNotAccepted { .. }
        | PublishStageCompositionRefusal::PricingTierNotAccepted { .. }
        | PublishStageCompositionRefusal::StatementFormNotAccepted { .. }
        | PublishStageCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | PublishStageCompositionRefusal::ReleaseSetDisallowsStatementForm { .. } => {
            PublishStageInputSlotRole::CompatibilityStatement
        }
        PublishStageCompositionRefusal::CounterLayoutMismatch { .. }
        | PublishStageCompositionRefusal::GroupIndexFormMismatch { .. } => {
            PublishStageInputSlotRole::PieceGeometry
        }
        PublishStageCompositionRefusal::DisclosureModeNotAccepted { .. }
        | PublishStageCompositionRefusal::PlaintextDisclosureModeMismatch { .. }
        | PublishStageCompositionRefusal::DisallowedCommitmentSchemeForCapability { .. } => {
            PublishStageInputSlotRole::MerkleCommitments
        }
        PublishStageCompositionRefusal::KeyLineageNotAccepted { .. }
        | PublishStageCompositionRefusal::KdfSuiteNotAccepted { .. }
        | PublishStageCompositionRefusal::PublisherSeedFormMismatch { .. } => {
            PublishStageInputSlotRole::PublisherDerivationSecret
        }
        PublishStageCompositionRefusal::CredentialFormNotAccepted { .. }
        | PublishStageCompositionRefusal::CredentialFormMismatch { .. }
        | PublishStageCompositionRefusal::SidecarWrapSuiteMismatch { .. } => {
            PublishStageInputSlotRole::CredentialAndSidecar
        }
        PublishStageCompositionRefusal::DeliveryStatementDisallowsMintIssuance { .. } => {
            PublishStageInputSlotRole::EnvelopeAndDelivery
        }
        PublishStageCompositionRefusal::EmittedSwarmLocatorFormNotAccepted { .. }
        | PublishStageCompositionRefusal::SignedIntentFormMismatch { .. }
        | PublishStageCompositionRefusal::SignedIntentFormNotAccepted { .. } => {
            PublishStageInputSlotRole::SignedIntentAndLocators
        }
        PublishStageCompositionRefusal::ClosureModeNotAccepted { .. }
        | PublishStageCompositionRefusal::ClosureDependencyCountExceedsDeclarationCapacity {
            ..
        } => PublishStageInputSlotRole::DependencyClosurePlan,
        PublishStageCompositionRefusal::MissingPublisherAuthorityProofClass { .. }
        | PublishStageCompositionRefusal::AuthorityProofClassNotAccepted { .. }
        | PublishStageCompositionRefusal::UnexpectedPublisherAuthorityProofForEscrow { .. }
        | PublishStageCompositionRefusal::UnexpectedClaimVoucherForEscrow { .. }
        | PublishStageCompositionRefusal::ClaimVoucherFormMismatch { .. }
        | PublishStageCompositionRefusal::ClaimVoucherFormNotAccepted { .. }
        | PublishStageCompositionRefusal::NonInitialPqKeyCommitmentForm { .. }
        | PublishStageCompositionRefusal::HandshakeKeyCommitmentDisallowedForChain { .. } => {
            PublishStageInputSlotRole::PublisherAuthorityProof
        }
        PublishStageCompositionRefusal::CommitmentSchemeSlotMismatch { slot, .. }
        | PublishStageCompositionRefusal::SwarmLocatorFormNotAccepted { slot, .. } => *slot,
        PublishStageCompositionRefusal::OperationNotAccepted { .. }
        | PublishStageCompositionRefusal::FinalityModeNotDeclared { .. }
        | PublishStageCompositionRefusal::CrashRepetitionNotAdmitted { .. }
        | PublishStageCompositionRefusal::InvalidForwardExecutionScope { .. }
        | PublishStageCompositionRefusal::RequiredInnerFamilyMissing { .. }
        | PublishStageCompositionRefusal::Declaration(_) => {
            PublishStageInputSlotRole::DeploymentAllocation
        }
    }
}

pub(super) fn build_expected_output_slot_and_form(
    output_forms: &PublishStageOutputForms,
    input_forms: &PublishStageInputForms,
) -> ExpectedOutputSlotAndForm {
    let slot_kind = match output_forms.output_slot_custody_mode() {
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce => {
            ValidOutcomeOutputSlotKind::IssuanceSecret(input_forms.issuance_secret_form())
        }
        OutputSlotCustodyMode::PublicMultiUse => {
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical)
        }
        OutputSlotCustodyMode::EncryptedMultiUse => {
            ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::EncryptedAtRest)
        }
        OutputSlotCustodyMode::PublicSingleUseClaimOnce => {
            ValidOutcomeOutputSlotKind::DeploymentAllocation(input_forms.deployment_id_form())
        }
    };
    let expected_slot =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0_u16,
            slot_kind,
        });
    let expected_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: output_forms.outcome_record_version(),
            output_slot: expected_slot,
        });
    ExpectedOutputSlotAndForm {
        slot: expected_slot,
        outcome_form: expected_form,
    }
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

pub(super) fn expect_resumed_output(
    output: IdempotencyStoreOutput,
    operation: PublishStageOperationKind,
) -> Result<StageResumeDecision, PublishStageError> {
    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => Ok(response.decision),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(
            PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
                operation,
                failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                source: Box::new(
                    PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant {
                        expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                        actual_operation: store_output_operation_kind(&output),
                    },
                ),
            }),
        ),
    }
}

pub(super) fn expect_settled_output(
    output: IdempotencyStoreOutput,
    operation: PublishStageOperationKind,
) -> Result<StageOutcomeSettledResponse, PublishStageError> {
    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(*settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(
            PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
                operation,
                failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                source: Box::new(
                    PublishStageReconcileProtocolError::UnexpectedStoreOutputVariant {
                        expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                        actual_operation: store_output_operation_kind(&output),
                    },
                ),
            }),
        ),
    }
}

pub(super) fn map_resume_store_error(
    store_err: IdempotencyStoreError,
    operation: PublishStageOperationKind,
) -> PublishStageError {
    match store_err.refusal_detail() {
        Some(IdempotencyStoreRefusalDetail::LiveLeaseConflict(_)) => {
            PublishStageError::from_ambiguous_live_lease_conflict(
                AmbiguousLiveLeaseConflictErrorParams {
                    operation,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                },
            )
        }
        Some(IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_)) => {
            PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                disposition: PublishStagePreEffectDisposition::ValueRefusal,
                operation,
                failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: PublishStagePreEffectRefusalDetail::KeyPayloadMismatch,
                unconsumed_single_use_inputs: Vec::new(),
            })
        }
        Some(IdempotencyStoreRefusalDetail::ReplayedFailure(observed_record)) => {
            match observed_record.record().envelope().clone().into_narrowing() {
                SettlementOutcomeNarrowing::ObservedSettlement(outcome) => {
                    let (disposition, recovery_action) = match outcome.observation().fact_kind() {
                        ObservedSettlementFactKind::NoEffectObserved => (
                            PublishStageSettledOrValueDisposition::ValueRefusal,
                            PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                        ),
                        ObservedSettlementFactKind::CounterpartyStateOccupied
                        | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                        | ObservedSettlementFactKind::RevertedOnServiceState => (
                            PublishStageSettledOrValueDisposition::SettledPostEffect,
                            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                        ),
                    };
                    PublishStageError::from_settled_refusal(SettledRefusalErrorParams {
                        disposition,
                        operation,
                        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                        recovery_action,
                        detail: PublishStageSettledRefusalDetail::ReplayedFailure { outcome },
                    })
                }
                SettlementOutcomeNarrowing::OutputProducts(_) => {
                    PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                        disposition: PublishStagePostEffectDisposition::SettledPostEffect,
                        operation,
                        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                        recovery_action:
                            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                        source: Box::new(
                            PublishStageReconcileProtocolError::UnexpectedObservedSettlementArm {
                                operation,
                            },
                        ),
                    })
                }
            }
        }
        Some(
            IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_)
            | IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_),
        )
        | None => match store_err.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => {
                PublishStageError::from_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition: PublishStagePreEffectDisposition::ValueRefusal,
                    operation,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action: PublishStageRecoveryAction::AlignPlanDeclarationAndRetry,
                    source: Box::new(store_err),
                    unconsumed_single_use_inputs: Vec::new(),
                })
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                    disposition: PublishStagePostEffectDisposition::SettledPostEffect,
                    operation,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action:
                        PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
                    source: Box::new(store_err),
                })
            }
            IdempotencyStoreDisposition::PreEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
                    disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
                    operation,
                    failed_capability: PublishStageFailedCapability::IdempotencyCustody,
                    recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
                    source: Box::new(store_err),
                })
            }
        },
    }
}

pub(super) fn map_settle_store_error(
    store_err: IdempotencyStoreError,
    operation: PublishStageOperationKind,
) -> PublishStageError {
    let is_settled = store_err.disposition()
        == IdempotencyStoreDisposition::SettledPostEffectFailure
        || matches!(
            store_err.refusal_detail(),
            Some(IdempotencyStoreRefusalDetail::RecordAlreadySettled(_))
        );
    let (disposition, recovery_action) = if is_settled {
        (
            PublishStagePostEffectDisposition::SettledPostEffect,
            PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        )
    } else {
        (
            PublishStagePostEffectDisposition::AmbiguousInFlight,
            PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
        )
    };
    PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
        disposition,
        operation,
        failed_capability: PublishStageFailedCapability::IdempotencyCustody,
        recovery_action,
        source: Box::new(store_err),
    })
}

pub(super) fn extract_output_envelope(
    output: &PublishStageOutput,
) -> Option<&SettlementOutcomeEnvelope> {
    match output {
        PublishStageOutput::DerivePublisherKeys(inner) => {
            inner.settlement_outcome_envelope.as_ref()
        }
        PublishStageOutput::PublishDeployment(inner) => inner.settlement_outcome_envelope.as_ref(),
        PublishStageOutput::BootstrapDependencyClosure(inner) => {
            inner.settlement_outcome_envelope.as_ref()
        }
        PublishStageOutput::SetDynamicPricingAndMint(inner) => {
            inner.settlement_outcome_envelope.as_ref()
        }
    }
}

pub(super) fn protocol_post_effect_error(
    operation: PublishStageOperationKind,
    failed_capability: PublishStageFailedCapability,
    protocol_err: PublishStageReconcileProtocolError,
) -> PublishStageError {
    PublishStageError::from_post_effect_member_source(PostEffectMemberErrorParams {
        disposition: PublishStagePostEffectDisposition::AmbiguousInFlight,
        operation,
        failed_capability,
        recovery_action: PublishStageRecoveryAction::InspectMemberDiagnosticsAndEscalate,
        source: Box::new(protocol_err),
    })
}

pub(super) fn validate_output_envelope_and_build_record(
    envelope: SettlementOutcomeEnvelope,
    ctx: &OutputRecordValidationContext<'_>,
) -> Result<IdempotencyOutcomeRecord, PublishStageError> {
    if envelope.fencing_token() != ctx.active_fencing_token {
        return Err(protocol_post_effect_error(
            ctx.operation,
            PublishStageFailedCapability::IdempotencyCustody,
            PublishStageReconcileProtocolError::SettlementEnvelopeFencingMismatch {
                expected_token: ctx.active_fencing_token,
                actual_token: envelope.fencing_token(),
            },
        ));
    }
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: ctx.namespace.clone(),
            stage_key: ctx.stage_key,
            input_fingerprint: ctx.recorded_fingerprint,
            deduplication_identity: ctx.recorded_deduplication.clone(),
            envelope,
            output_slot_declarations: vec![ctx.expected_output_slot],
        })
        .map_err(|decl_err| {
            protocol_post_effect_error(
                ctx.operation,
                PublishStageFailedCapability::IdempotencyCustody,
                PublishStageReconcileProtocolError::InvalidOutcomeRecord(decl_err),
            )
        })?;
    if !outcome_record.matches_form(ctx.expected_output_outcome_form) {
        return Err(protocol_post_effect_error(
            ctx.operation,
            PublishStageFailedCapability::IdempotencyCustody,
            PublishStageReconcileProtocolError::OutcomeRecordFormMismatch {
                operation: ctx.operation,
            },
        ));
    }
    Ok(outcome_record)
}

pub(super) fn split_output_for_settlement(output: PublishStageOutput) -> SplitSettlementOutput {
    match output {
        PublishStageOutput::DerivePublisherKeys(derive_output) => {
            let inner = *derive_output;
            let custody_slot =
                SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                    slot_index: 0_u16,
                    product: CustodyEligibleProtocolProduct::IssuanceSecret(inner.issuance_secret),
                });
            let reconciled = PublishStageReconciledOutputPayload::CustodiedDeriveKeys(Box::new(
                ReconciledDerivePublisherKeysCustody {
                    deployment_id: inner.deployment_id,
                    deployment_allocation_receipt: inner.deployment_allocation_receipt,
                    parameter_set: inner.parameter_set,
                    derived_group_keys: inner.derived_group_keys,
                },
            ));
            SplitSettlementOutput {
                payload: reconciled,
                single_use_output_custody: vec![custody_slot],
            }
        }
        PublishStageOutput::PublishDeployment(_)
        | PublishStageOutput::BootstrapDependencyClosure(_)
        | PublishStageOutput::SetDynamicPricingAndMint(_) => SplitSettlementOutput {
            payload: PublishStageReconciledOutputPayload::Complete(Box::new(output)),
            single_use_output_custody: Vec::new(),
        },
    }
}
