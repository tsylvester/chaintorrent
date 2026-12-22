//! Policy port-contract checks 4..5 (`SponsorshipBudgetAndQuotaExhaustion` and `ZeroRttRejectingTlsProfileEnforcement`) for [`super::run_submission_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::acceptance::{
    SubmissionCompositionRefusal, SubmissionInputFormDescriptors, admit_submission_composition,
};
use crate::call::{SubmissionCallDeps, SubmissionCallParams, call_submission};
use crate::declaration::{
    SponsorshipEnvelopeFormDescriptor, SubmissionFundingMode, SubmissionOperationKind,
    signed_intent_single_use_form_descriptor,
};
use crate::error::SubmissionDisposition;
use crate::port::ISubmissionPort;

use super::contract_fixtures::{
    build_fresh_port_payload, build_intent_fixture, build_malformed_tls_descriptor,
    build_quota_for_plan, build_sponsorship_for_plan, build_stage_key, build_tls_descriptor,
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

pub(super) async fn check_sponsorship_budget_and_quota_exhaustion(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::SponsorshipBudgetAndQuotaExhaustion;
    // Passing initial_sponsor_budget_units = Some(0) is valid for both SelfFunded (0 required)
    // and Sponsored (0 <= MAX_SPONSOR_UNITS, triggering pool exhaustion).
    let subject = prepare_subject(
        deps,
        check,
        initial_unix_millis,
        SubmissionConfirmationMode::ImmediateAtRequestedTier,
        Some(0),
    )?;
    let (namespace, chain_id) =
        pick_primary_namespace_and_chain(&subject.declaration, target_chain_ids, check)?;
    let tls_form = pick_tls_form(&subject.declaration, check)?;
    let tls_profile = build_tls_descriptor(tls_form, false, check)?;
    let intent_form = signed_intent_form_for_namespace(namespace);
    let action = pick_action_kind(&subject.declaration, check)?;
    let payment_class = pick_payment_class(&subject.declaration, false, check)?;
    let min_tier = pick_confirmation_tier(&subject.declaration, payment_class, false, check)?;
    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };

    match subject.declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => {
            let plan = build_submit_plan_for_declaration(
                &subject.declaration,
                chain_id,
                payment_class,
                min_tier,
                check,
            )?;
            let sp_form = match namespace {
                Caip2ChainNamespace::Eip155 => {
                    SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster
                }
                Caip2ChainNamespace::ChainPq => {
                    SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87
                }
            };
            let accept_err = admit_submission_composition(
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
                    sponsorship_envelope_form: Some(sp_form),
                    quota_allowance_form: None,
                },
            );
            if !matches!(
                accept_err,
                Err(SubmissionCompositionRefusal::SelfFundedForbidsSponsorship)
            ) {
                return Err(SubmissionPortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
            let fixture = build_intent_fixture(chain_id, action, 1, 0x63, 0x23, check)?;
            let sp = build_sponsorship_for_plan(
                sp_form,
                &fixture.deduplication_key,
                100,
                CONTRACT_DEFAULT_EXPIRY_SECS,
                check,
            )?;
            let stage_key = build_stage_key(20, initial_unix_millis, check)?;
            let res = call_submission(
                &call_deps,
                SubmissionCallParams {
                    identifier: subject.declaration.identifier(),
                    plan_params: plan,
                },
                build_fresh_port_payload(stage_key, fixture.product, tls_profile, Some(sp), None),
            )
            .await;
            match res {
                Ok(_) => Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                }),
                Err(err) => {
                    assert_refusal_and_single_use_recovery(
                        err,
                        SubmissionDisposition::ValueRefusal,
                        &fixture.expected_copy,
                        check,
                        SubmissionOperationKind::SubmitIntent,
                    )?;
                    Ok(2)
                }
            }
        }
        SubmissionFundingMode::Sponsored => {
            let plan = build_submit_plan_for_declaration(
                &subject.declaration,
                chain_id,
                payment_class,
                min_tier,
                check,
            )?;
            let fixture = build_intent_fixture(chain_id, action, 1, 0x64, 0x24, check)?;
            let sp = match plan.sponsorship_envelope_form() {
                Some(form) => Some(build_sponsorship_for_plan(
                    form,
                    &fixture.deduplication_key,
                    plan.max_sponsor_units(),
                    CONTRACT_DEFAULT_EXPIRY_SECS,
                    check,
                )?),
                None => None,
            };
            let quota = match plan.quota_allowance_form() {
                Some(form) => Some(build_quota_for_plan(
                    form,
                    &fixture.deduplication_key,
                    plan.max_sponsor_units().max(1_000),
                    plan.max_sponsor_units().max(1_000),
                    CONTRACT_DEFAULT_EXPIRY_SECS,
                    BTreeSet::from([action]),
                    check,
                )?),
                None => None,
            };
            let stage_key = build_stage_key(21, initial_unix_millis, check)?;
            let res = call_submission(
                &call_deps,
                SubmissionCallParams {
                    identifier: subject.declaration.identifier(),
                    plan_params: plan,
                },
                build_fresh_port_payload(stage_key, fixture.product, tls_profile, sp, quota),
            )
            .await;
            match res {
                Ok(_) => Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                }),
                Err(err) => {
                    assert_refusal_and_single_use_recovery(
                        err,
                        SubmissionDisposition::PreEffectFailure,
                        &fixture.expected_copy,
                        check,
                        SubmissionOperationKind::SubmitIntent,
                    )?;
                    Ok(2)
                }
            }
        }
    }
}

pub(super) async fn check_zero_rtt_rejecting_tls_profile_enforcement(
    deps: &SubmissionPortContractRunnerDeps,
    initial_unix_millis: u64,
    target_chain_ids: &BTreeMap<Caip2ChainNamespace, Caip2ChainId>,
) -> Result<u32, SubmissionPortContractViolation> {
    let check = SubmissionPortContractCheck::ZeroRttRejectingTlsProfileEnforcement;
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
    let zero_rtt_tls = build_malformed_tls_descriptor(tls_form, check)?;
    let intent_form = signed_intent_form_for_namespace(namespace);
    let action = pick_action_kind(&subject.declaration, check)?;
    let payment_class = pick_payment_class(&subject.declaration, false, check)?;
    let min_tier = pick_confirmation_tier(&subject.declaration, payment_class, false, check)?;
    let plan = build_submit_plan_for_declaration(
        &subject.declaration,
        chain_id,
        payment_class,
        min_tier,
        check,
    )?;

    let zero_rtt_accept = admit_submission_composition(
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
            tls_zero_rtt_disabled: false,
            sponsorship_envelope_form: plan.sponsorship_envelope_form(),
            quota_allowance_form: plan.quota_allowance_form(),
        },
    );
    if !matches!(
        zero_rtt_accept,
        Err(SubmissionCompositionRefusal::TlsZeroRttMustBeDisabled)
    ) {
        return Err(SubmissionPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        });
    }

    for &candidate_tls_form in &TlsProfileDescriptorFormDescriptor::ALL {
        if !subject
            .declaration
            .accepted_tls_profile_forms()
            .contains(&candidate_tls_form)
        {
            let unaccepted_res = admit_submission_composition(
                &subject.declaration,
                &plan,
                SubmissionInputFormDescriptors {
                    signed_intent_form: intent_form,
                    signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
                        intent_form,
                    )),
                    intent_action: action,
                    replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
                    tls_profile_form: candidate_tls_form,
                    tls_zero_rtt_disabled: true,
                    sponsorship_envelope_form: plan.sponsorship_envelope_form(),
                    quota_allowance_form: plan.quota_allowance_form(),
                },
            );
            if unaccepted_res.is_ok() {
                return Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
                    check,
                    operation_kind: SubmissionOperationKind::SubmitIntent,
                });
            }
        }
    }

    let port_ref: &dyn ISubmissionPort = subject.port.as_ref();
    let call_deps = SubmissionCallDeps {
        members: BTreeMap::from([(subject.declaration.identifier(), port_ref)]),
    };
    let fixture = build_intent_fixture(chain_id, action, 1, 0x65, 0x25, check)?;
    let sp = match plan.sponsorship_envelope_form() {
        Some(form) => Some(build_sponsorship_for_plan(
            form,
            &fixture.deduplication_key,
            plan.max_sponsor_units(),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            check,
        )?),
        None => None,
    };
    let quota = match plan.quota_allowance_form() {
        Some(form) => Some(build_quota_for_plan(
            form,
            &fixture.deduplication_key,
            plan.max_sponsor_units().max(1_000),
            plan.max_sponsor_units().max(1_000),
            CONTRACT_DEFAULT_EXPIRY_SECS,
            BTreeSet::from([action]),
            check,
        )?),
        None => None,
    };
    let stage_key = build_stage_key(30, initial_unix_millis, check)?;
    let res = call_submission(
        &call_deps,
        SubmissionCallParams {
            identifier: subject.declaration.identifier(),
            plan_params: plan,
        },
        build_fresh_port_payload(stage_key, fixture.product, zero_rtt_tls, sp, quota),
    )
    .await;
    match res {
        Ok(_) => Err(SubmissionPortContractViolation::ExpectedRefusalMissing {
            check,
            operation_kind: SubmissionOperationKind::SubmitIntent,
        }),
        Err(err) => {
            assert_refusal_and_single_use_recovery(
                err,
                SubmissionDisposition::ValueRefusal,
                &fixture.expected_copy,
                check,
                SubmissionOperationKind::SubmitIntent,
            )?;
            Ok(2)
        }
    }
}
