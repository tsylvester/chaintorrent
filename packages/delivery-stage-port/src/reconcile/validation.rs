//! Pre-dispatch admission validation, snapshot conformance checks, `OutputProducts` re-framing, and key-only rerun output conformance validation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS,
    OutputSlotCustodyMode, SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomeNarrowing, SettlementOutcomePayload, SettlementOutcomeRecordVersion,
    StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyOutcomeArmForm,
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind, OutcomeOutputSlotDeclaration,
    ProtocolProductCustodySlotParams, ServiceDeduplicationIdentity, SingleUseCustodySlot,
    SingleUseCustodySlotForm,
};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::acceptance::DeliveryStageOutputSlotForm;
use crate::declaration::{
    ClaimLineageMode, DeliveryStageFormDescriptor, DeliveryStageOperationKind,
    DeliveryStageOutputSlot,
};
use crate::port::{
    ClaimLineageOutput, DeliveryStageOutput, DeliveryStagePortParams,
    DeliveryStageSettlementSnapshot, IDeliveryStagePort,
};

use super::interface::{
    DeliveryStageReconcileDeps, DeliveryStageReconcileError, DeliveryStageReconcileParams,
    DeliveryStageReconcilePayload, DeliveryStageReconcilePortDefect,
};

#[derive(Clone, Copy)]
pub(super) struct HandoverSlotExpectation {
    pub(super) slot_index: u16,
    pub(super) secret_form: IssuanceSecretFormDescriptor,
}

pub(super) struct ValidatedPreDispatch<'a> {
    pub(super) member: &'a dyn IDeliveryStagePort,
    pub(super) operation_kind: DeliveryStageOperationKind,
    pub(super) actual_scope: ExecutionIdempotencyScopeKind,
    pub(super) output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
    pub(super) handover_slot: Option<HandoverSlotExpectation>,
    pub(super) port_params: DeliveryStagePortParams,
}

pub(super) const fn minimum_settlement_tier_for_form(
    form: DeliveryStageFormDescriptor,
) -> Option<SettlementTierIdentifier> {
    match form {
        DeliveryStageFormDescriptor::Mint(mint) => Some(mint.minimum_settlement_tier()),
        DeliveryStageFormDescriptor::ResaleTransfer(resale) => {
            Some(resale.minimum_settlement_tier())
        }
        DeliveryStageFormDescriptor::AssetScopeGrant(grant) => {
            Some(grant.minimum_settlement_tier())
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(archive) => {
            Some(archive.minimum_settlement_tier())
        }
        DeliveryStageFormDescriptor::ClaimLineage(_) => None,
    }
}

fn handover_output_form_from_admitted(
    params: &DeliveryStageReconcileParams,
) -> Result<Option<IssuanceSecretFormDescriptor>, DeliveryStageReconcileError> {
    let forms = &params.admitted_output_forms;
    match forms.admitted_form {
        DeliveryStageFormDescriptor::ClaimLineage(claim)
            if claim.lineage_mode() == ClaimLineageMode::IssuanceSecretHandover =>
        {
            match forms
                .output_slots
                .get(&DeliveryStageOutputSlot::HandedOverIssuanceSecret)
            {
                Some(DeliveryStageOutputSlotForm::HandedOverIssuanceSecret { form, .. }) => {
                    Ok(Some(*form))
                }
                Some(
                    DeliveryStageOutputSlotForm::DeliveredEnvelope(_)
                    | DeliveryStageOutputSlotForm::DeliveryStatement(_)
                    | DeliveryStageOutputSlotForm::DeliveryProof(_)
                    | DeliveryStageOutputSlotForm::SettledInterval(_)
                    | DeliveryStageOutputSlotForm::SettledPaymentAsset(_)
                    | DeliveryStageOutputSlotForm::ClaimSidecarRoot(_)
                    | DeliveryStageOutputSlotForm::RetiredParameterSet(_),
                )
                | None => Err(DeliveryStageReconcileError::AdmittedOutputFormsInconsistent),
            }
        }
        DeliveryStageFormDescriptor::Mint(_)
        | DeliveryStageFormDescriptor::ResaleTransfer(_)
        | DeliveryStageFormDescriptor::AssetScopeGrant(_)
        | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
        | DeliveryStageFormDescriptor::ClaimLineage(_) => Ok(None),
    }
}

pub(super) fn validate_pre_dispatch<'a>(
    deps: &'a DeliveryStageReconcileDeps,
    params: &DeliveryStageReconcileParams,
    payload: &DeliveryStageReconcilePayload,
) -> Result<ValidatedPreDispatch<'a>, DeliveryStageReconcileError> {
    let forms = &params.admitted_output_forms;
    let Some(member_box) = deps.delivery_members.get(&forms.member_id) else {
        return Err(DeliveryStageReconcileError::UnselectedDeliveryMember {
            identifier: forms.member_id,
        });
    };

    if payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(DeliveryStageReconcileError::ZeroReconcileStartTimestamp);
    }

    let operation_kind = forms.admitted_form.operation_kind();
    if forms.operation_kind != operation_kind
        || forms.verified_verifier_form != forms.admitted_form.verifier_form()
        || !forms
            .release_form
            .admits_statement_form(forms.compatibility_statement_form)
        || (forms.admitted_form.chain_forms() == SuiteChainFormsIdentifier::Evm
            && forms.release_form != ReleaseCompatibilitySetFormDescriptor::DualStage)
    {
        return Err(DeliveryStageReconcileError::AdmittedOutputFormsInconsistent);
    }
    let admitted_handover_form = handover_output_form_from_admitted(params)?;

    if forms
        .admitted_form
        .requires_delivery_only_ownership_transition()
        && !params.enforces_delivery_only_ownership_guard
    {
        return Err(
            DeliveryStageReconcileError::DeliveryOnlyOwnershipGuardMissing { operation_kind },
        );
    }

    let actual_scope = payload.idempotency_key.execution_scope_kind();
    let declared_scope = forms.finality.execution_scope_kind();
    let finality_mode = forms.finality.finality_mode();
    let scope_allowed = actual_scope == declared_scope
        || (finality_mode.requires_finalizer_and_compensation()
            && matches!(
                actual_scope,
                ExecutionIdempotencyScopeKind::SagaFinalizer
                    | ExecutionIdempotencyScopeKind::SagaCompensation
            ));
    if !scope_allowed {
        return Err(DeliveryStageReconcileError::ExecutionScopeDisallowed {
            operation_kind,
            finality_mode,
            declared_scope,
            actual_scope,
        });
    }

    let output_slot_declarations = match payload.expected_outcome_form.arm_form() {
        IdempotencyOutcomeArmForm::OutputProducts { output_slots } => output_slots.clone(),
        IdempotencyOutcomeArmForm::ObservedSettlement { .. } => {
            return Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { operation_kind });
        }
    };

    let is_primary_handover = actual_scope == declared_scope && admitted_handover_form.is_some();
    let single_use_slots: Vec<OutcomeOutputSlotDeclaration> = output_slot_declarations
        .iter()
        .copied()
        .filter(|slot| slot.custody_mode().is_single_use())
        .collect();

    let handover_slot = if is_primary_handover {
        let Some(expected_secret_form) = admitted_handover_form else {
            return Err(DeliveryStageReconcileError::AdmittedOutputFormsInconsistent);
        };
        if single_use_slots.len() != 1 {
            return Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { operation_kind });
        }
        let slot = single_use_slots[0];
        if slot.custody_mode() != OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
            || slot.single_use_custody_form()
                != Some(SingleUseCustodySlotForm::IssuanceSecret(
                    expected_secret_form,
                ))
        {
            return Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { operation_kind });
        }
        Some(HandoverSlotExpectation {
            slot_index: slot.slot_index(),
            secret_form: expected_secret_form,
        })
    } else {
        if !single_use_slots.is_empty() {
            return Err(DeliveryStageReconcileError::ExpectedOutcomeFormInvalid { operation_kind });
        }
        None
    };

    let required_ops = [
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::RenewStageLease,
        IdempotencyStoreOperationKind::SettleStageOutcome,
    ];
    let admitted_ops = params.store_call_params.plan_params.admitted_operations();
    for required_op in required_ops {
        if !admitted_ops.contains(&required_op) {
            return Err(
                DeliveryStageReconcileError::StorePlanMissingRequiredOperation {
                    operation_kind: required_op,
                },
            );
        }
    }

    let port_params = DeliveryStagePortParams {
        selected_form: forms.admitted_form,
        release_form: forms.release_form,
        compatibility_statement_form: forms.compatibility_statement_form,
        expected_verifier_form: forms.verified_verifier_form,
        finality: forms.finality,
        enforces_delivery_only_ownership_guard: params.enforces_delivery_only_ownership_guard,
    };

    Ok(ValidatedPreDispatch {
        member: member_box.as_ref(),
        operation_kind,
        actual_scope,
        output_slot_declarations,
        handover_slot,
        port_params,
    })
}

pub(super) fn validate_snapshot_header(
    snapshot: &DeliveryStageSettlementSnapshot,
    expected_operation: DeliveryStageOperationKind,
    key_issued_at_unix_millis: u64,
    active_fencing_token: FencingToken,
) -> Result<(), DeliveryStageReconcileError> {
    let (actual_operation, observed_at) = match snapshot {
        DeliveryStageSettlementSnapshot::Settled(settled) => (
            settled.operation_kind,
            settled.observed_at_unix_millis.get(),
        ),
        DeliveryStageSettlementSnapshot::Pending(pending) => (
            pending.operation_kind,
            pending.observed_at_unix_millis.get(),
        ),
        DeliveryStageSettlementSnapshot::Absent(absent) => {
            (absent.operation_kind, absent.observed_at_unix_millis.get())
        }
        DeliveryStageSettlementSnapshot::ObservedRefusal(refusal) => (
            refusal.operation_kind,
            refusal.observation.observed_at_unix_millis(),
        ),
    };
    if actual_operation != expected_operation {
        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SnapshotOperationMismatch,
            active_fencing_token,
        });
    }
    if observed_at < key_issued_at_unix_millis {
        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
            active_fencing_token,
        });
    }
    Ok(())
}

pub(super) struct ReframeOutputProductsParams<'a> {
    pub(super) namespace: IdempotencyNamespace,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) deduplication_identity: Option<ServiceDeduplicationIdentity>,
    pub(super) record_version: SettlementOutcomeRecordVersion,
    pub(super) active_fencing_token: FencingToken,
    pub(super) settled_at_unix_millis: u64,
    pub(super) output_envelope: SettlementOutcomeEnvelope,
    pub(super) output_slot_declarations: Vec<OutcomeOutputSlotDeclaration>,
    pub(super) expected_outcome_form: &'a IdempotencyOutcomeRecordForm,
}

pub(super) fn reframe_output_products_record(
    params: ReframeOutputProductsParams<'_>,
) -> Result<IdempotencyOutcomeRecord, DeliveryStageReconcileError> {
    let active_fencing_token = params.active_fencing_token;
    let slots = match params.output_envelope.payload() {
        SettlementOutcomePayload::OutputProducts { slots } => slots.clone(),
        SettlementOutcomePayload::ObservedSettlement(_) => {
            return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
                active_fencing_token,
            });
        }
    };
    let reframed_envelope =
        SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: params.record_version,
            fencing_token: active_fencing_token,
            settled_at_unix_millis: params.settled_at_unix_millis,
            payload: SettlementOutcomePayload::OutputProducts { slots },
        })
        .map_err(|_| DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
            active_fencing_token,
        })?;
    let record = IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
        namespace: params.namespace,
        stage_key: params.stage_key,
        input_fingerprint: params.input_fingerprint,
        deduplication_identity: params.deduplication_identity,
        envelope: reframed_envelope,
        output_slot_declarations: params.output_slot_declarations,
    })
    .map_err(|_| DeliveryStageReconcileError::NonConformantPortOutput {
        defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
        active_fencing_token,
    })?;
    if !record.matches_form(params.expected_outcome_form) {
        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::OutcomeEnvelopeDisagreesWithForm,
            active_fencing_token,
        });
    }
    Ok(record)
}

pub(super) struct ValidatedRerunOutput {
    pub(super) observed_tier: Option<SettlementTierIdentifier>,
    pub(super) settled_at_unix_millis: u64,
    pub(super) output_envelope: SettlementOutcomeEnvelope,
    pub(super) single_use_output_custody: Vec<SingleUseCustodySlot>,
}

pub(super) struct ValidateRerunOutputParams {
    pub(super) actual_scope: ExecutionIdempotencyScopeKind,
    pub(super) admitted_form: DeliveryStageFormDescriptor,
    pub(super) handover_slot: Option<HandoverSlotExpectation>,
    pub(super) key_issued_at_unix_millis: u64,
    pub(super) active_fencing_token: FencingToken,
    pub(super) output: DeliveryStageOutput,
}

fn check_tier_or_defect(
    observed: SettlementTierIdentifier,
    minimum: SettlementTierIdentifier,
    active_fencing_token: FencingToken,
) -> Result<(), DeliveryStageReconcileError> {
    if !observed.satisfies_minimum(minimum) {
        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::RerunTierBelowMinimum,
            active_fencing_token,
        });
    }
    Ok(())
}

pub(super) fn validate_rerun_output(
    params: ValidateRerunOutputParams,
) -> Result<ValidatedRerunOutput, DeliveryStageReconcileError> {
    let token = params.active_fencing_token;
    let operation_kind = params.admitted_form.operation_kind();

    let (observed_tier, envelope, explicit_settled_at, single_use_output_custody) = match params
        .actual_scope
    {
        ExecutionIdempotencyScopeKind::SagaFinalizer => match params.output {
            DeliveryStageOutput::Finalized(hook) if hook.operation_kind == operation_kind => {
                if let (Some(tier), Some(min_tier)) = (
                    hook.observed_tier,
                    minimum_settlement_tier_for_form(params.admitted_form),
                ) {
                    check_tier_or_defect(tier, min_tier, token)?;
                }
                (
                    hook.observed_tier,
                    hook.outcome_envelope,
                    Some(hook.settled_at_unix_millis.get()),
                    Vec::new(),
                )
            }
            DeliveryStageOutput::Mint(_)
            | DeliveryStageOutput::ResaleTransfer(_)
            | DeliveryStageOutput::AssetScopeGrant(_)
            | DeliveryStageOutput::ArchiveEnvelopePickup(_)
            | DeliveryStageOutput::ClaimLineage(_)
            | DeliveryStageOutput::Finalized(_)
            | DeliveryStageOutput::Compensated(_) => {
                return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                    defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
                    active_fencing_token: token,
                });
            }
        },
        ExecutionIdempotencyScopeKind::SagaCompensation => match params.output {
            DeliveryStageOutput::Compensated(hook) if hook.operation_kind == operation_kind => (
                hook.observed_tier,
                hook.outcome_envelope,
                Some(hook.settled_at_unix_millis.get()),
                Vec::new(),
            ),
            DeliveryStageOutput::Mint(_)
            | DeliveryStageOutput::ResaleTransfer(_)
            | DeliveryStageOutput::AssetScopeGrant(_)
            | DeliveryStageOutput::ArchiveEnvelopePickup(_)
            | DeliveryStageOutput::ClaimLineage(_)
            | DeliveryStageOutput::Finalized(_)
            | DeliveryStageOutput::Compensated(_) => {
                return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                    defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
                    active_fencing_token: token,
                });
            }
        },
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
            match (params.admitted_form, params.output) {
                (DeliveryStageFormDescriptor::Mint(form), DeliveryStageOutput::Mint(out)) => {
                    check_tier_or_defect(out.observed_tier, form.minimum_settlement_tier(), token)?;
                    (
                        Some(out.observed_tier),
                        out.outcome_envelope,
                        None,
                        Vec::new(),
                    )
                }
                (
                    DeliveryStageFormDescriptor::ResaleTransfer(form),
                    DeliveryStageOutput::ResaleTransfer(out),
                ) => {
                    check_tier_or_defect(out.observed_tier, form.minimum_settlement_tier(), token)?;
                    (
                        Some(out.observed_tier),
                        out.outcome_envelope,
                        None,
                        Vec::new(),
                    )
                }
                (
                    DeliveryStageFormDescriptor::AssetScopeGrant(form),
                    DeliveryStageOutput::AssetScopeGrant(out),
                ) => {
                    check_tier_or_defect(out.observed_tier, form.minimum_settlement_tier(), token)?;
                    (
                        Some(out.observed_tier),
                        out.outcome_envelope,
                        None,
                        Vec::new(),
                    )
                }
                (
                    DeliveryStageFormDescriptor::ArchiveEnvelopePickup(form),
                    DeliveryStageOutput::ArchiveEnvelopePickup(out),
                ) => {
                    if out.recovery_channel != form.recovery_channel() {
                        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                            defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
                            active_fencing_token: token,
                        });
                    }
                    check_tier_or_defect(out.observed_tier, form.minimum_settlement_tier(), token)?;
                    (
                        Some(out.observed_tier),
                        out.outcome_envelope,
                        None,
                        Vec::new(),
                    )
                }
                (
                    DeliveryStageFormDescriptor::ClaimLineage(form),
                    DeliveryStageOutput::ClaimLineage(out),
                ) => match (form.lineage_mode(), *out) {
                    (ClaimLineageMode::SidecarAddition, ClaimLineageOutput::SidecarAddition(s)) => {
                        (Some(s.observed_tier), s.outcome_envelope, None, Vec::new())
                    }
                    (
                        ClaimLineageMode::IssuanceSecretHandover,
                        ClaimLineageOutput::IssuanceSecretHandover(h),
                    ) => {
                        let Some(expected_handover) = params.handover_slot else {
                            return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                                defect:
                                    DeliveryStageReconcilePortDefect::HandoverSecretFormMismatch,
                                active_fencing_token: token,
                            });
                        };
                        if h.handed_over_issuance_secret.form_descriptor()
                            != expected_handover.secret_form
                        {
                            return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                                defect:
                                    DeliveryStageReconcilePortDefect::HandoverSecretFormMismatch,
                                active_fencing_token: token,
                            });
                        }
                        let custody_slot = SingleUseCustodySlot::from_protocol_product(
                            ProtocolProductCustodySlotParams {
                                slot_index: expected_handover.slot_index,
                                product: CustodyEligibleProtocolProduct::IssuanceSecret(
                                    h.handed_over_issuance_secret,
                                ),
                            },
                        );
                        (
                            Some(h.observed_tier),
                            h.outcome_envelope,
                            None,
                            vec![custody_slot],
                        )
                    }
                    (
                        ClaimLineageMode::VoluntaryReplacement,
                        ClaimLineageOutput::VoluntaryReplacement(v),
                    ) => (Some(v.observed_tier), v.outcome_envelope, None, Vec::new()),
                    (
                        ClaimLineageMode::ParameterSetRetirement,
                        ClaimLineageOutput::ParameterSetRetirement(r),
                    ) => (Some(r.observed_tier), r.outcome_envelope, None, Vec::new()),
                    (
                        ClaimLineageMode::SidecarAddition
                        | ClaimLineageMode::IssuanceSecretHandover
                        | ClaimLineageMode::VoluntaryReplacement
                        | ClaimLineageMode::ParameterSetRetirement,
                        ClaimLineageOutput::SidecarAddition(_)
                        | ClaimLineageOutput::IssuanceSecretHandover(_)
                        | ClaimLineageOutput::VoluntaryReplacement(_)
                        | ClaimLineageOutput::ParameterSetRetirement(_),
                    ) => {
                        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                            defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
                            active_fencing_token: token,
                        });
                    }
                },
                (
                    DeliveryStageFormDescriptor::Mint(_)
                    | DeliveryStageFormDescriptor::ResaleTransfer(_)
                    | DeliveryStageFormDescriptor::AssetScopeGrant(_)
                    | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
                    | DeliveryStageFormDescriptor::ClaimLineage(_),
                    DeliveryStageOutput::Mint(_)
                    | DeliveryStageOutput::ResaleTransfer(_)
                    | DeliveryStageOutput::AssetScopeGrant(_)
                    | DeliveryStageOutput::ArchiveEnvelopePickup(_)
                    | DeliveryStageOutput::ClaimLineage(_)
                    | DeliveryStageOutput::Finalized(_)
                    | DeliveryStageOutput::Compensated(_),
                ) => {
                    return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                        defect: DeliveryStageReconcilePortDefect::RerunOutputArmMismatch,
                        active_fencing_token: token,
                    });
                }
            }
        }
    };

    let envelope_settled_at = envelope.settled_at_unix_millis();
    if envelope_settled_at < params.key_issued_at_unix_millis
        || explicit_settled_at.is_some_and(|ts| ts < params.key_issued_at_unix_millis)
    {
        return Err(DeliveryStageReconcileError::NonConformantPortOutput {
            defect: DeliveryStageReconcilePortDefect::SettlementTimestampPrecedesKeyIssue,
            active_fencing_token: token,
        });
    }
    let settled_at_unix_millis = match explicit_settled_at {
        Some(ts) => ts.max(envelope_settled_at),
        None => envelope_settled_at,
    };

    let output_envelope = match envelope.into_narrowing() {
        SettlementOutcomeNarrowing::OutputProducts(output_env) => output_env,
        SettlementOutcomeNarrowing::ObservedSettlement(_) => {
            return Err(DeliveryStageReconcileError::NonConformantPortOutput {
                defect: DeliveryStageReconcilePortDefect::RerunOutputCarriesObservedRefusal,
                active_fencing_token: token,
            });
        }
    };

    Ok(ValidatedRerunOutput {
        observed_tier,
        settled_at_unix_millis,
        output_envelope,
        single_use_output_custody,
    })
}
