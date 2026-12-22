//! Pre-dispatch authority, member/version, TLS/dedup/sponsorship/quota, composition-acceptance, and reclaimed-custody validation helpers for [`super`].

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreOperationKind, ServiceDeduplicationIdentity,
    SingleUseCustodySlot, SingleUseCustodyValue,
};
use protocol_products::intent_and_voucher_forms::{SignedIntentProduct, SignedIntentReceiptParams};

use crate::acceptance::{
    SubmissionAcceptedOutputForms, SubmissionInputFormDescriptors, admit_submission_composition,
};
use crate::declaration::{
    QuotaActionCheckParams, QuotaAllowanceReceiptParams, QuotaAllowanceView,
    SponsorshipEnvelopeReceiptParams, SubmissionDeduplicationKey, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPlanParameters,
    SubmissionPlanParametersConstructorParams, SubmissionSlotIdentifier,
    signed_intent_single_use_form_descriptor,
};

use super::interface::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileDeps, SubmissionReconcileError,
    SubmissionReconcileParams, SubmissionReconcilePayload, SubmissionReconcileRegisteredMember,
};

pub(super) struct ValidatedPreDispatch<'a> {
    pub(super) member: &'a SubmissionReconcileRegisteredMember,
    pub(super) query_plan_params: SubmissionPlanParameters,
    pub(super) accepted_submission_forms: SubmissionAcceptedOutputForms,
}

fn validate_sponsorship_and_quota_inputs(
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
) -> Result<(), SubmissionReconcileError> {
    let plan = &params.submission_plan_params;
    let is_submit = plan.operation_kind() == SubmissionOperationKind::SubmitIntent;
    let is_self_funded = plan.funding_mode() == SubmissionFundingMode::SelfFunded;
    let requires_rerun_slots = is_submit
        && params.absence_policy == SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey;

    match (
        is_submit && !is_self_funded,
        plan.sponsorship_envelope_form(),
        &payload.sponsorship_envelope,
    ) {
        (false, _, Some(_)) | (true, None, Some(_)) => {
            return Err(SubmissionReconcileError::UnexpectedSponsorSlotOnInput {
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            });
        }
        (true, Some(_), None) if requires_rerun_slots => {
            return Err(SubmissionReconcileError::MissingRerunSponsorSlot {
                slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
            });
        }
        (true, Some(expected_form), Some(envelope)) => {
            if envelope.form_descriptor() != expected_form {
                return Err(SubmissionReconcileError::SponsorSlotFormMismatch {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                });
            }
            let view = envelope
                .decode_receipt(SponsorshipEnvelopeReceiptParams {
                    accepted_form: expected_form,
                })
                .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
            if view.chain_id != *payload.deduplication_key.chain_id()
                || view.beneficiary_principal != *payload.deduplication_key.acting_identity()
                || view.intent_nonce != payload.deduplication_key.intent_nonce()
                || view.unsigned_intent_digest
                    != *payload.deduplication_key.unsigned_intent_commitment()
            {
                return Err(SubmissionReconcileError::SponsorSlotDeduplicationMismatch {
                    slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
                });
            }
        }
        (false, _, None) | (true, None, None) | (true, Some(_), None) => {}
    }

    match (
        is_submit && !is_self_funded,
        plan.quota_allowance_form(),
        &payload.quota_allowance,
    ) {
        (false, _, Some(_)) | (true, None, Some(_)) => {
            return Err(SubmissionReconcileError::UnexpectedSponsorSlotOnInput {
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            });
        }
        (true, Some(_), None) if requires_rerun_slots => {
            return Err(SubmissionReconcileError::MissingRerunSponsorSlot {
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            });
        }
        (true, Some(expected_form), Some(quota)) => {
            if quota.form_descriptor() != expected_form {
                return Err(SubmissionReconcileError::SponsorSlotFormMismatch {
                    slot: SubmissionSlotIdentifier::QuotaAllowance,
                });
            }
            let view = quota
                .decode_receipt(QuotaAllowanceReceiptParams {
                    accepted_form: expected_form,
                })
                .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
            let (quota_chain_id, grantee_principal) = match &view {
                QuotaAllowanceView::PeriodicWindow(v) => (&v.chain_id, &v.grantee_principal),
                QuotaAllowanceView::AllowedActions(v) => (&v.chain_id, &v.grantee_principal),
                QuotaAllowanceView::PeriodicAllowedActions(v) => {
                    (&v.chain_id, &v.grantee_principal)
                }
            };
            if quota_chain_id != payload.deduplication_key.chain_id()
                || grantee_principal != payload.deduplication_key.acting_identity()
            {
                return Err(SubmissionReconcileError::SponsorSlotDeduplicationMismatch {
                    slot: SubmissionSlotIdentifier::QuotaAllowance,
                });
            }
            let action_kind = payload.deduplication_key.action_kind();
            let admitted = quota
                .admits_action(QuotaActionCheckParams { action_kind })
                .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
            if !admitted {
                return Err(SubmissionReconcileError::QuotaActionDisallowed { action_kind });
            }
        }
        (false, _, None) | (true, None, None) | (true, Some(_), None) => {}
    }

    Ok(())
}

pub(super) fn validate_pre_dispatch<'a>(
    deps: &'a SubmissionReconcileDeps,
    params: &SubmissionReconcileParams,
    payload: &SubmissionReconcilePayload,
) -> Result<ValidatedPreDispatch<'a>, SubmissionReconcileError> {
    let operation_kind = params.submission_plan_params.operation_kind();
    if !operation_kind.performs_irreversible_effect() {
        return Err(
            SubmissionReconcileError::NonIrreversibleOperationDisallowed { operation_kind },
        );
    }
    if payload.execution_context.call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(SubmissionReconcileError::ZeroCallStartTimestamp);
    }
    let store_plan = &params.store_call_params.plan_params;
    let missing_table = (!store_plan
        .admitted_tables()
        .contains(&IdempotencyRecordTableKind::StageLeasesAndOutcomes))
    .then_some(IdempotencyRecordTableKind::StageLeasesAndOutcomes);
    let missing_operation = if !store_plan
        .admitted_operations()
        .contains(&IdempotencyStoreOperationKind::ResumeStageByKey)
    {
        Some(IdempotencyStoreOperationKind::ResumeStageByKey)
    } else if !store_plan
        .admitted_operations()
        .contains(&IdempotencyStoreOperationKind::SettleStageOutcome)
    {
        Some(IdempotencyStoreOperationKind::SettleStageOutcome)
    } else {
        None
    };
    if missing_table.is_some() || missing_operation.is_some() {
        return Err(SubmissionReconcileError::StoreHolderAuthorityInsufficient {
            missing_table,
            missing_operation,
        });
    }

    let Some(member) = deps.submission_members.get(&params.identifier) else {
        return Err(SubmissionReconcileError::UnselectedSubmissionMember {
            identifier: params.identifier,
        });
    };
    if member.declaration.identifier() != params.identifier {
        return Err(
            SubmissionReconcileError::MemberDeclarationIdentifierMismatch {
                expected_identifier: params.identifier,
                actual_identifier: member.declaration.identifier(),
            },
        );
    }
    if !member
        .declaration
        .emitted_outcome_record_versions()
        .contains(&params.outcome_record_version)
    {
        return Err(SubmissionReconcileError::OutcomeRecordVersionNotEmitted {
            record_version: params.outcome_record_version,
        });
    }

    let _tls_view = member
        .declaration
        .admits_tls_profile(&payload.tls_profile)
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
    let plan_chain_id = params.submission_plan_params.target_chain_id();
    let dedup_chain_id = payload.deduplication_key.chain_id();
    if dedup_chain_id != plan_chain_id {
        return Err(SubmissionReconcileError::DeduplicationChainMismatch {
            plan_chain_id: Box::new(plan_chain_id.clone()),
            dedup_chain_id: Box::new(dedup_chain_id.clone()),
        });
    }

    validate_sponsorship_and_quota_inputs(params, payload)?;

    let plan = &params.submission_plan_params;
    let query_plan_params =
        SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
            funding_mode: plan.funding_mode(),
            target_chain_id: plan.target_chain_id().clone(),
            signed_intent_form: plan.signed_intent_form(),
            operation_kind: SubmissionOperationKind::QueryReceipt,
            payment_class: plan.payment_class(),
            sponsorship_envelope_form: plan.sponsorship_envelope_form(),
            quota_allowance_form: plan.quota_allowance_form(),
            tls_profile_form: plan.tls_profile_form(),
            minimum_confirmation_tier: plan.minimum_confirmation_tier(),
            finality_mode: SubmissionFinalityMode::Resumable,
            replay_keying_mode: plan.replay_keying_mode(),
            max_call_payload_bytes: plan.max_call_payload_bytes(),
            deadline_millis: plan.deadline_millis(),
            max_sponsor_units: plan.max_sponsor_units(),
        })
        .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;

    let query_input_forms = SubmissionInputFormDescriptors {
        signed_intent_form: plan.signed_intent_form(),
        signed_intent_single_use_form: None,
        intent_action: payload.deduplication_key.action_kind(),
        replay_keying_mode: payload.deduplication_key.intent_nonce().replay_mode(),
        tls_profile_form: payload.tls_profile.form_descriptor(),
        tls_zero_rtt_disabled: true,
        sponsorship_envelope_form: None,
        quota_allowance_form: None,
    };
    let _accepted_query_forms =
        admit_submission_composition(&member.declaration, &query_plan_params, query_input_forms)
            .map_err(SubmissionReconcileError::Composition)?;

    let (submission_single_use, submission_sponsorship, submission_quota) = match operation_kind {
        SubmissionOperationKind::SubmitIntent => (
            Some(signed_intent_single_use_form_descriptor(
                plan.signed_intent_form(),
            )),
            plan.sponsorship_envelope_form(),
            plan.quota_allowance_form(),
        ),
        SubmissionOperationKind::QueryReceipt
        | SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => (None, None, None),
    };
    let submission_input_forms = SubmissionInputFormDescriptors {
        signed_intent_form: plan.signed_intent_form(),
        signed_intent_single_use_form: submission_single_use,
        intent_action: payload.deduplication_key.action_kind(),
        replay_keying_mode: payload.deduplication_key.intent_nonce().replay_mode(),
        tls_profile_form: payload.tls_profile.form_descriptor(),
        tls_zero_rtt_disabled: true,
        sponsorship_envelope_form: submission_sponsorship,
        quota_allowance_form: submission_quota,
    };
    let accepted_submission_forms =
        admit_submission_composition(&member.declaration, plan, submission_input_forms)
            .map_err(SubmissionReconcileError::Composition)?;

    Ok(ValidatedPreDispatch {
        member,
        query_plan_params,
        accepted_submission_forms,
    })
}

pub(super) fn matches_chain_intent_dedup(
    recorded: &ServiceDeduplicationIdentity,
    expected: &SubmissionDeduplicationKey,
) -> bool {
    match recorded {
        ServiceDeduplicationIdentity::ChainIntent {
            chain_id,
            acting_principal,
            action_kind,
            intent_nonce,
        } => {
            chain_id == expected.chain_id()
                && acting_principal == expected.acting_identity()
                && *action_kind == expected.action_kind()
                && *intent_nonce == expected.intent_nonce()
        }
        ServiceDeduplicationIdentity::ClaimVoucher { .. }
        | ServiceDeduplicationIdentity::KeyRotation { .. }
        | ServiceDeduplicationIdentity::RegistryDeployment { .. }
        | ServiceDeduplicationIdentity::MerkleArtifact { .. }
        | ServiceDeduplicationIdentity::HostResource { .. } => false,
    }
}

pub(super) struct ReclaimedCustodyIntent {
    pub(super) signed_intent: Option<SignedIntentProduct>,
}

pub(super) fn validate_reclaimed_dedup_and_custody(
    plan_params: &SubmissionPlanParameters,
    expected_dedup: &SubmissionDeduplicationKey,
    recorded_deduplication: Option<&ServiceDeduplicationIdentity>,
    mut in_flight_custody_slots: Vec<SingleUseCustodySlot>,
) -> Result<ReclaimedCustodyIntent, SubmissionReconcileError> {
    let Some(recorded) = recorded_deduplication else {
        return Err(SubmissionReconcileError::RecordedDeduplicationMismatch);
    };
    if !matches_chain_intent_dedup(recorded, expected_dedup) {
        return Err(SubmissionReconcileError::RecordedDeduplicationMismatch);
    }

    match plan_params.operation_kind() {
        SubmissionOperationKind::SubmitIntent => {
            if in_flight_custody_slots.len() != 1 {
                return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                    expected_slot_count: 1,
                    actual_slot_count: in_flight_custody_slots.len(),
                });
            }
            let Some(slot) = in_flight_custody_slots.pop() else {
                return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                    expected_slot_count: 1,
                    actual_slot_count: 0,
                });
            };
            if slot.slot_index() != 0 {
                return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                    expected_slot_count: 1,
                    actual_slot_count: 1,
                });
            }
            let signed_intent = match slot.into_value() {
                SingleUseCustodyValue::SignedIntent(intent) => intent,
                SingleUseCustodyValue::RawWrapper(_)
                | SingleUseCustodyValue::DeploymentAllocation(_)
                | SingleUseCustodyValue::IssuanceSecret(_)
                | SingleUseCustodyValue::ClaimVoucher(_) => {
                    return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                        expected_slot_count: 1,
                        actual_slot_count: 1,
                    });
                }
            };
            let expected_form = plan_params.signed_intent_form();
            let actual_form = signed_intent.form_descriptor();
            if actual_form != expected_form {
                return Err(SubmissionReconcileError::CustodySignedIntentFormMismatch {
                    expected_form,
                    actual_form,
                });
            }
            let view = signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: expected_form,
                })
                .map_err(|err| SubmissionReconcileError::IntentAndVoucherForms(Box::new(err)))?;
            let derived = SubmissionDeduplicationKey::from_signed_intent_view(&view)
                .map_err(|err| SubmissionReconcileError::Declaration(Box::new(err)))?;
            if derived != *expected_dedup {
                return Err(SubmissionReconcileError::CustodyDeduplicationMismatch);
            }
            Ok(ReclaimedCustodyIntent {
                signed_intent: Some(signed_intent),
            })
        }
        SubmissionOperationKind::CompensateProvisional
        | SubmissionOperationKind::FinalizeProvisional => {
            if !in_flight_custody_slots.is_empty() {
                return Err(SubmissionReconcileError::CustodySlotContractInvalid {
                    expected_slot_count: 0,
                    actual_slot_count: in_flight_custody_slots.len(),
                });
            }
            Ok(ReclaimedCustodyIntent {
                signed_intent: None,
            })
        }
        SubmissionOperationKind::QueryReceipt => Err(
            SubmissionReconcileError::NonIrreversibleOperationDisallowed {
                operation_kind: SubmissionOperationKind::QueryReceipt,
            },
        ),
    }
}
