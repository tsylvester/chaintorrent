//! Policy port-contract checks 2..3 (`ExplicitNonceReplayAndSignatureInvariance` and `NonzeroPaidSelfFundedIsolation`) for [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::acceptance::{
    SubmissionCompositionRefusal, SubmissionInputFormDescriptors, admit_submission_composition,
};
use crate::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use crate::declaration::{
    SubmissionFundingMode, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
    SubmissionReceiptReceiptParams, signed_intent_single_use_form_descriptor,
};
use crate::error::SubmissionDisposition;
use crate::port::{ISubmissionPort, SubmissionOutput};

use super::contract_fixtures::{
    build_fresh_port_payload, build_intent_fixture, build_quota_for_plan,
    build_sponsorship_for_plan, build_stage_key, build_tls_descriptor,
};
use super::contract_helpers::{
    CONTRACT_DEFAULT_EXPIRY_SECS, assert_refusal_and_single_use_recovery,
    build_submit_plan_for_declaration, pick_action_kind, pick_confirmation_tier,
    pick_payment_class, pick_primary_namespace_and_chain, pick_tls_form, prepare_subject,
    signed_intent_form_for_namespace,
};
use super::interface::{
    SubmissionConfirmationMode, SubmissionPortContractCheck, SubmissionPortContractRunnerDeps,
    SubmissionPortContractViolation,
};

pub(super) async fn check_explicit_nonce_replay_and_signature_invariance(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::ExplicitNonceReplayAndSignatureInvariance;
    let subject = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        None,
    )?;
    if !subject
        .declaration
        .supported_operations()
        .contains(&SubmissionOperationKind::SubmitIntent)
    {
        return Ok(1);
    }
    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };
    let tls_form = pick_tls_form(&subject.declaration, check)?;
    let tls_profile = build_tls_descriptor(tls_form, false, check)?;
    let action_kind = pick_action_kind(&subject.declaration, check)?;
    let payment_class = pick_payment_class(&subject.declaration, false, check)?;
    let min_tier = pick_confirmation_tier(&subject.declaration, payment_class, false, check)?;
    let mut verified_cases = 0_u32;

    for (idx, &namespace) in subject
        .declaration
        .accepted_chain_namespaces()
        .iter()
        .enumerate()
    {
        let Some(chain_id) = target_chain_ids.get(&namespace) else {
            return Err(SubmissionPortContractViolation::MissingTargetChainId { namespace });
        };
        let plan = build_submit_plan_for_declaration(
            &subject.declaration,
            chain_id,
            payment_class,
            min_tier,
            check,
        )?;
        let salt = u8::try_from(idx).unwrap_or(0);
        let stage_key = build_stage_key(salt.wrapping_add(1), initial_unix_millis, check)?;

        let first = build_intent_fixture(chain_id, action_kind, 1, 0x51, 0x31, check)?;
        let sp_first = match plan.sponsorship_envelope_form() {
            Some(form) => Some(build_sponsorship_for_plan(
                form,
                &first.deduplication_key,
                plan.max_sponsor_units(),
                CONTRACT_DEFAULT_EXPIRY_SECS,
                check,
            )?),
            None => None,
        };
        let quota_first = match plan.quota_allowance_form() {
            Some(form) => Some(build_quota_for_plan(
                form,
                &first.deduplication_key,
                plan.max_sponsor_units().max(1_000),
                plan.max_sponsor_units().max(1_000),
                CONTRACT_DEFAULT_EXPIRY_SECS,
                BTreeSet::from([action_kind]),
                check,
            )?),
            None => None,
        };
        let out = call_submission(
            &call_deps,
            SubmissionCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: plan.clone(),
            },
            build_fresh_port_payload(
                stage_key,
                first.product,
                tls_profile.clone(),
                sp_first.clone(),
                quota_first.clone(),
            ),
        )
        .await
        .map_err(
            |source| SubmissionPortContractViolation::UnexpectedPortError {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
                source: Box::new(source),
            },
        )?;
        if !matches!(out, SubmissionOutput::Receipt(_)) {
            return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            });
        }

        // Re-signed / mauled signature bytes with identical explicit IntentNonce must be refused (`X33`).
        let mauled = build_intent_fixture(chain_id, action_kind, 1, 0x99, 0x31, check)?;
        if mauled.deduplication_key != first.deduplication_key {
            return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: SubmissionOperationKind::SubmitIntent,
            });
        }
        let mauled_res = call_submission(
            &call_deps,
            SubmissionCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: plan.clone(),
            },
            build_fresh_port_payload(
                stage_key,
                mauled.product,
                tls_profile.clone(),
                sp_first,
                quota_first.clone(),
            ),
        )
        .await;
        match mauled_res {
            Ok(_) => {
                return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            Err(err) => assert_refusal_and_single_use_recovery(
                err,
                SubmissionDisposition::ValueRefusal,
                &mauled.expected_copy,
                check,
                SubmissionOperationKind::SubmitIntent,
            )?,
        }

        // Distinct payload at the identical explicit IntentNonce must also be refused (`X33`).
        let conflict = build_intent_fixture(chain_id, action_kind, 1, 0x77, 0x42, check)?;
        let sp_conflict = match plan.sponsorship_envelope_form() {
            Some(form) => Some(build_sponsorship_for_plan(
                form,
                &conflict.deduplication_key,
                plan.max_sponsor_units(),
                CONTRACT_DEFAULT_EXPIRY_SECS,
                check,
            )?),
            None => None,
        };
        let conflict_res = call_submission(
            &call_deps,
            SubmissionCallParams {
                identifier: subject.declaration.identifier(),
                plan_params: plan,
            },
            build_fresh_port_payload(
                stage_key,
                conflict.product,
                tls_profile.clone(),
                sp_conflict,
                quota_first,
            ),
        )
        .await;
        match conflict_res {
            Ok(_) => {
                return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            Err(err) => assert_refusal_and_single_use_recovery(
                err,
                SubmissionDisposition::ValueRefusal,
                &conflict.expected_copy,
                check,
                SubmissionOperationKind::SubmitIntent,
            )?,
        }
        verified_cases = verified_cases.saturating_add(3);
    }
    Ok(verified_cases.max(1))
}

pub(super) async fn check_nonzero_paid_self_funded_isolation(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::NonzeroPaidSelfFundedIsolation;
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
    let intent_form = signed_intent_form_for_namespace(namespace);
    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };

    match subject.declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => {
            if !subject
                .declaration
                .supported_operations()
                .contains(&SubmissionOperationKind::SubmitIntent)
            {
                return Ok(1);
            }
            let paid_class = pick_payment_class(&subject.declaration, true, check)?;
            let tier = pick_confirmation_tier(&subject.declaration, paid_class, false, check)?;
            let action = if subject
                .declaration
                .accepted_actions()
                .contains(&IntentActionKind::Lock)
            {
                IntentActionKind::Lock
            } else {
                pick_action_kind(&subject.declaration, check)?
            };
            let plan = build_submit_plan_for_declaration(
                &subject.declaration,
                chain_id,
                paid_class,
                tier,
                check,
            )?;
            let accepted = admit_submission_composition(
                &subject.declaration,
                &plan,
                SubmissionInputFormDescriptors {
                    signed_intent_form: intent_form,
                    signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                        intent_form,
                    )),
                    intent_action: action,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    tls_profile_form: tls_form,
                    tls_zero_rtt_disabled: true,
                    sponsorship_envelope_form: None,
                    quota_allowance_form: None,
                },
            )
            .map_err(
                |_| SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                },
            )?;
            let fixture = build_intent_fixture(chain_id, action, 1, 0x61, 0x21, check)?;
            let stage_key = build_stage_key(10, initial_unix_millis, check)?;
            let out = call_submission(
                &call_deps,
                SubmissionCallParams {
                    identifier: subject.declaration.identifier(),
                    plan_params: plan,
                },
                build_fresh_port_payload(stage_key, fixture.product, tls_profile, None, None),
            )
            .await
            .map_err(|source| {
                SubmissionPortContractViolation::UnexpectedPortError {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                    source: Box::new(source),
                }
            })?;
            let SubmissionOutput::Receipt(receipt) = out else {
                return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            };
            let decoded = receipt
                .decode_receipt(SubmissionReceiptReceiptParams {
                    accepted_form: accepted.receipt_form,
                })
                .map_err(
                    |source| SubmissionPortContractViolation::DeclarationFailed {
                        check,
                        source: Box::new(source),
                    },
                )?;
            if decoded.funding_mode != SubmissionFundingMode::SelfFunded
                || decoded.sponsorship_units_consumed != 0
            {
                return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            Ok(2)
        }
        SubmissionFundingMode::Sponsored => {
            let paid_tier = pick_confirmation_tier(
                &subject.declaration,
                SubmissionPaymentClassForm::NonzeroPaidNative,
                false,
                check,
            )?;
            let paid_plan =
                SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
                    funding_mode: SubmissionFundingMode::SelfFunded,
                    target_chain_id: chain_id.clone(),
                    signed_intent_form: intent_form,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                    payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
                    sponsorship_envelope_form: None,
                    quota_allowance_form: None,
                    tls_profile_form: tls_form,
                    minimum_confirmation_tier: paid_tier,
                    finality_mode: subject.declaration.finality_mode(),
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    max_call_payload_bytes: subject.declaration.max_call_payload_bytes().min(4_096),
                    deadline_millis: 5_000,
                    max_sponsor_units: 0,
                })
                .map_err(|source| {
                    SubmissionPortContractViolation::DeclarationFailed {
                        check,
                        source: Box::new(source),
                    }
                })?;
            let action = pick_action_kind(&subject.declaration, check)?;
            let paid_refusal = admit_submission_composition(
                &subject.declaration,
                &paid_plan,
                SubmissionInputFormDescriptors {
                    signed_intent_form: intent_form,
                    signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                        intent_form,
                    )),
                    intent_action: action,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    tls_profile_form: tls_form,
                    tls_zero_rtt_disabled: true,
                    sponsorship_envelope_form: None,
                    quota_allowance_form: None,
                },
            );
            if !matches!(
                paid_refusal,
                Err(SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded { .. })
            ) {
                return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            let free_plan = build_submit_plan_for_declaration(
                &subject.declaration,
                chain_id,
                SubmissionPaymentClassForm::ZeroPricedFreePath,
                paid_tier,
                check,
            )?;
            let lock_refusal = admit_submission_composition(
                &subject.declaration,
                &free_plan,
                SubmissionInputFormDescriptors {
                    signed_intent_form: intent_form,
                    signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                        intent_form,
                    )),
                    intent_action: IntentActionKind::Lock,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    tls_profile_form: tls_form,
                    tls_zero_rtt_disabled: true,
                    sponsorship_envelope_form: free_plan.sponsorship_envelope_form(),
                    quota_allowance_form: free_plan.quota_allowance_form(),
                },
            );
            if !matches!(
                lock_refusal,
                Err(SubmissionCompositionRefusal::UnsponsorableActionRefused { .. })
            ) {
                return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            let lock_fixture =
                build_intent_fixture(chain_id, IntentActionKind::Lock, 1, 0x62, 0x22, check)?;
            let sp = match free_plan.sponsorship_envelope_form() {
                Some(form) => Some(build_sponsorship_for_plan(
                    form,
                    &lock_fixture.deduplication_key,
                    free_plan.max_sponsor_units(),
                    CONTRACT_DEFAULT_EXPIRY_SECS,
                    check,
                )?),
                None => None,
            };
            let quota = match free_plan.quota_allowance_form() {
                Some(form) => Some(build_quota_for_plan(
                    form,
                    &lock_fixture.deduplication_key,
                    free_plan.max_sponsor_units().max(1_000),
                    free_plan.max_sponsor_units().max(1_000),
                    CONTRACT_DEFAULT_EXPIRY_SECS,
                    BTreeSet::from([action]),
                    check,
                )?),
                None => None,
            };
            let stage_key = build_stage_key(11, initial_unix_millis, check)?;
            let lock_port_res = call_submission(
                &call_deps,
                SubmissionCallParams {
                    identifier: subject.declaration.identifier(),
                    plan_params: free_plan,
                },
                build_fresh_port_payload(stage_key, lock_fixture.product, tls_profile, sp, quota),
            )
            .await;
            match lock_port_res {
                Ok(_) => {
                    return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                        check,
                        operation_kind: SubmissionOperationKind::SubmitIntent,
                    });
                }
                Err(err) => assert_refusal_and_single_use_recovery(
                    err,
                    SubmissionDisposition::ValueRefusal,
                    &lock_fixture.expected_copy,
                    check,
                    SubmissionOperationKind::SubmitIntent,
                )?,
            }
            Ok(3)
        }
    }
}
