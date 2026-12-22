//! Confirmation-staging port-contract check 6 (`StagedChainConfirmationAndReceiptQuery`) for [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use crate::declaration::{
    SubmissionFinalityMode, SubmissionOperationKind, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams,
};
use crate::port::{ISubmissionPort, SubmissionOutput};

use super::contract_fixtures::{
    build_fresh_port_payload, build_intent_fixture, build_keyed_port_payload, build_quota_for_plan,
    build_sponsorship_for_plan, build_stage_key, build_tls_descriptor,
};
use super::contract_helpers::{
    CONTRACT_DEFAULT_EXPIRY_SECS, build_query_plan_for_declaration,
    build_submit_plan_for_declaration, pick_action_kind, pick_confirmation_tier,
    pick_payment_class, pick_primary_namespace_and_chain, pick_tls_form, prepare_subject,
};
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractConfirmationParams, AdvancePortContractConfirmationPayload,
    SubmissionConfirmationMode, SubmissionPortContractCheck, SubmissionPortContractRunnerDeps,
    SubmissionPortContractViolation,
};

pub(super) async fn check_staged_chain_confirmation_and_receipt_query(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::StagedChainConfirmationAndReceiptQuery;
    let subject = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::PendingUntilAdvanced,
        None,
    )?;
    if !subject
        .declaration
        .supported_operations()
        .contains(&SubmissionOperationKind::SubmitIntent)
        || !subject
            .declaration
            .supported_operations()
            .contains(&SubmissionOperationKind::QueryReceipt)
    {
        return Ok(1);
    }
    let (_namespace, chain_id) =
        pick_primary_namespace_and_chain(&subject.declaration, target_chain_ids, check)?;
    let tls_form = pick_tls_form(&subject.declaration, check)?;
    let tls_profile = build_tls_descriptor(tls_form, false, check)?;
    let action = pick_action_kind(&subject.declaration, check)?;
    let payment_class = pick_payment_class(&subject.declaration, false, check)?;
    let target_tier = pick_confirmation_tier(&subject.declaration, payment_class, true, check)?;
    let submit_plan = build_submit_plan_for_declaration(
        &subject.declaration,
        chain_id,
        payment_class,
        target_tier,
        check,
    )?;
    let query_plan = build_query_plan_for_declaration(
        &subject.declaration,
        chain_id,
        payment_class,
        target_tier,
        check,
    )?;
    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };
    let stage_key = build_stage_key(40, initial_unix_millis, check)?;
    let fixture = build_intent_fixture(chain_id, action, 1, 0x66, 0x26, check)?;

    // 1. Absent prior to submission
    let absent_out = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: query_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            fixture.deduplication_key.clone(),
            tls_profile.clone(),
            None,
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
            source: Box::new(source),
        },
    )?;
    if !matches!(absent_out, SubmissionOutput::Absent(_)) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }

    // 2. SubmitIntent enters PendingUntilAdvanced
    let sp = match submit_plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &fixture.deduplication_key,
            submit_plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let quota = match submit_plan.quota_allowance_form() {
        Some(form) => Some(build_quota_for_plan(
            form,
            &fixture.deduplication_key,
            submit_plan.max_sponsor_units().max(1_000),
            submit_plan.max_sponsor_units().max(1_000),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            BTreeSet::from([action]),
            check,
        )?),
        None => None,
    };
    let submit_out = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: submit_plan,
        },
        build_fresh_port_payload(stage_key, fixture.product, tls_profile.clone(), sp, quota),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
            source: Box::new(source),
        },
    )?;
    if !matches!(submit_out, SubmissionOutput::Receipt(_)) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }

    // 3. QueryReceipt returns Pending ahead of confirmation
    let pending_out = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: query_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            fixture.deduplication_key.clone(),
            tls_profile.clone(),
            None,
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
            source: Box::new(source),
        },
    )?;
    if !matches!(pending_out, SubmissionOutput::Pending(_)) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }

    // 4. Advance confirmation & clock via driver
    let observed_tier = subject
        .driver
        .advance_confirmation(
            AdvancePortContractConfirmationParams { target_tier },
            AdvancePortContractConfirmationPayload {
                deduplication_key: fixture.deduplication_key.clone(),
            },
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if observed_tier != target_tier {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }
    let updated_clock = subject
        .driver
        .advance_subject_clock(
            AdvancePortContractClockParams {
                delta_millis: 1_000,
            },
            AdvancePortContractClockPayload,
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::DriverOperationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if updated_clock <= subject.current_unix_millis {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }

    // 5. QueryReceipt returns confirmed Receipt at target_tier
    let confirmed_out = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: query_plan,
        },
        build_keyed_port_payload(stage_key, fixture.deduplication_key, tls_profile, None),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
            source: Box::new(source),
        },
    )?;
    let SubmissionOutput::Receipt(receipt) = confirmed_out else {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    };
    let expected_form = match subject.declaration.finality_mode() {
        SubmissionFinalityMode::Compensable => {
            SubmissionReceiptFormDescriptor::ProvisionalReservation
        }
        SubmissionFinalityMode::Terminal | SubmissionFinalityMode::Resumable => {
            SubmissionReceiptFormDescriptor::ConfirmedSettlement
        }
    };
    let decoded = receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(
            |source| SubmissionPortContractViolation::DeclarationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if !decoded.settlement_tier.satisfies_minimum(target_tier) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::QueryReceipt,
        });
    }
    Ok(5)
}
