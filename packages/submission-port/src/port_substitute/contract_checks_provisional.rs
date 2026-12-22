//! Provisional `Compensable` lifecycle port-contract check 7 (`ProvisionalCompensableLifecycle`) for [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::{
    SubmissionCompositionRefusal, SubmissionInputFormDescriptors, admit_submission_composition,
};
use crate::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use crate::declaration::{
    SubmissionFinalityMode, SubmissionOperationKind, SubmissionReceiptFormDescriptor,
    SubmissionReceiptReceiptParams, SubmissionSettlementStatus,
};
use crate::error::SubmissionDisposition;
use crate::port::{ISubmissionPort, SubmissionOutput};

use super::contract_fixtures::{
    build_fresh_port_payload, build_intent_fixture, build_keyed_port_payload, build_quota_for_plan,
    build_sponsorship_for_plan, build_stage_key, build_tls_descriptor,
};
use super::contract_helpers::{
    CONTRACT_DEFAULT_EXPIRY_SECS, build_provisional_plan_for_declaration,
    build_submit_plan_for_declaration, pick_action_kind, pick_confirmation_tier,
    pick_payment_class, pick_primary_namespace_and_chain, pick_tls_form, prepare_subject,
    signed_intent_form_for_namespace,
};
use super::interface::{
    SubmissionConfirmationMode, SubmissionPortContractCheck, SubmissionPortContractRunnerDeps,
    SubmissionPortContractViolation,
};

pub(super) async fn check_provisional_compensable_lifecycle(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::ProvisionalCompensableLifecycle;
    let subject = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    let (namespace, chain_id) =
        pick_primary_namespace_and_chain(&subject.declaration, target_chain_ids, check)?;
    let tls_form = pick_tls_form(&subject.declaration, check)?;
    let tls_profile = build_tls_descriptor(tls_form, false, check)?;
    let action = pick_action_kind(&subject.declaration, check)?;
    let payment_class = pick_payment_class(&subject.declaration, false, check)?;
    let min_tier = pick_confirmation_tier(&subject.declaration, payment_class, false, check)?;
    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };
    let stage_key = build_stage_key(50, initial_unix_millis, check)?;
    let finalize_plan = build_provisional_plan_for_declaration(
        &subject.declaration,
        chain_id,
        SubmissionOperationKind::FinalizeProvisional,
        payment_class,
        min_tier,
        check,
    )?;
    let compensate_plan = build_provisional_plan_for_declaration(
        &subject.declaration,
        chain_id,
        SubmissionOperationKind::CompensateProvisional,
        payment_class,
        min_tier,
        check,
    )?;

    if subject.declaration.finality_mode() != SubmissionFinalityMode::Compensable {
        let intent_form = signed_intent_form_for_namespace(namespace);
        let refuse_comp = admit_submission_composition(
            &subject.declaration,
            &compensate_plan,
            SubmissionInputFormDescriptors {
                signed_intent_form: intent_form,
                signed_intent_single_use_form: None,
                intent_action: action,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                tls_profile_form: tls_form,
                tls_zero_rtt_disabled: true,
                sponsorship_envelope_form: None,
                quota_allowance_form: None,
            },
        );
        if !matches!(
            refuse_comp,
            Err(SubmissionCompositionRefusal::OperationNotSupported { .. })
        ) {
            return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::CompensateProvisional,
            });
        }
        let fixture = build_intent_fixture(chain_id, action, 1, 0x67, 0x27, check)?;
        let res = call_submission(
            &call_deps,
            SubmissionCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: compensate_plan,
            },
            build_keyed_port_payload(
                stage_key,
                fixture.deduplication_key,
                tls_profile,
                Some(FencingToken::initial()),
            ),
        )
        .await;
        match res {
            Ok(_) => {
                return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::CompensateProvisional,
                });
            }
            Err(err) => {
                if err.disposition() != SubmissionDisposition::ValueRefusal {
                    return Err(
                        SubmissionPortContractViolation::RefusalDispositionMismatch {
                            check,
                            expected_disposition: SubmissionDisposition::ValueRefusal,
                            actual_disposition: err.disposition(),
                        },
                    );
                }
            }
        }
        return Ok(2);
    }

    let submit_plan = build_submit_plan_for_declaration(
        &subject.declaration,
        chain_id,
        payment_class,
        min_tier,
        check,
    )?;
    // Intent 1: Submit -> FinalizeProvisional twice -> CompensateProvisional conflict
    let f1 = build_intent_fixture(chain_id, action, 1, 0x68, 0x28, check)?;
    let sp1 = match submit_plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &f1.deduplication_key,
            submit_plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let q1 = match submit_plan.quota_allowance_form() {
        Some(form) => Some(build_quota_for_plan(
            form,
            &f1.deduplication_key,
            submit_plan.max_sponsor_units().max(1_000),
            submit_plan.max_sponsor_units().max(1_000),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            BTreeSet::from([action]),
            check,
        )?),
        None => None,
    };
    let _ = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: submit_plan.clone(),
        },
        build_fresh_port_payload(stage_key, f1.product, tls_profile.clone(), sp1, q1.clone()),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
            source: Box::new(source),
        },
    )?;
    let fin_1 = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: finalize_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            f1.deduplication_key.clone(),
            tls_profile.clone(),
            Some(FencingToken::initial()),
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
            source: Box::new(source),
        },
    )?;
    let fin_1_dup = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: finalize_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            f1.deduplication_key.clone(),
            tls_profile.clone(),
            Some(FencingToken::initial()),
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
            source: Box::new(source),
        },
    )?;
    if fin_1 != fin_1_dup {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
        });
    }
    let SubmissionOutput::Receipt(fin_receipt) = fin_1 else {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
        });
    };
    let fin_view = fin_receipt
        .decode_receipt(SubmissionReceiptReceiptParams {
            accepted_form: SubmissionReceiptFormDescriptor::ProvisionalReservation,
        })
        .map_err(
            |source| SubmissionPortContractViolation::DeclarationFailed {
                check,
                source: Box::new(source),
            },
        )?;
    if fin_view.settlement_status != SubmissionSettlementStatus::Finalized {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
        });
    }
    let comp_conflict = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: compensate_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            f1.deduplication_key,
            tls_profile.clone(),
            Some(FencingToken::initial()),
        ),
    )
    .await;
    match comp_conflict {
        Ok(_) => {
            return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                check,
                operation_kind: SubmissionOperationKind::CompensateProvisional,
            });
        }
        Err(err) if err.disposition() != SubmissionDisposition::ValueRefusal => {
            return Err(
                SubmissionPortContractViolation::RefusalDispositionMismatch {
                    check,
                    expected_disposition: SubmissionDisposition::ValueRefusal,
                    actual_disposition: err.disposition(),
                },
            );
        }
        Err(_) => {}
    }

    // Intent 2: Submit -> CompensateProvisional twice -> FinalizeProvisional conflict
    let f2 = build_intent_fixture(chain_id, action, 2, 0x69, 0x29, check)?;
    let sp2 = match submit_plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &f2.deduplication_key,
            submit_plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let _ = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: submit_plan,
        },
        build_fresh_port_payload(stage_key, f2.product, tls_profile.clone(), sp2, q1),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
            source: Box::new(source),
        },
    )?;
    let comp_2 = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: compensate_plan.clone(),
        },
        build_keyed_port_payload(
            stage_key,
            f2.deduplication_key.clone(),
            tls_profile.clone(),
            Some(FencingToken::initial()),
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::CompensateProvisional,
            source: Box::new(source),
        },
    )?;
    let comp_2_dup = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: compensate_plan,
        },
        build_keyed_port_payload(
            stage_key,
            f2.deduplication_key.clone(),
            tls_profile.clone(),
            Some(FencingToken::initial()),
        ),
    )
    .await
    .map_err(
        |source| SubmissionPortContractViolation::UnexpectedPortError {
            check,
            operation_kind: SubmissionOperationKind::CompensateProvisional,
            source: Box::new(source),
        },
    )?;
    if comp_2 != comp_2_dup {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::CompensateProvisional,
        });
    }
    let fin_conflict = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: finalize_plan,
        },
        build_keyed_port_payload(
            stage_key,
            f2.deduplication_key,
            tls_profile,
            Some(FencingToken::initial()),
        ),
    )
    .await;
    match fin_conflict {
        Ok(_) => Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
            check,
            operation_kind: SubmissionOperationKind::FinalizeProvisional,
        }),
        Err(err) if err.disposition() != SubmissionDisposition::ValueRefusal => Err(
            SubmissionPortContractViolation::RefusalDispositionMismatch {
                check,
                expected_disposition: SubmissionDisposition::ValueRefusal,
                actual_disposition: err.disposition(),
            },
        ),
        Err(_) => Ok(6),
    }
}
