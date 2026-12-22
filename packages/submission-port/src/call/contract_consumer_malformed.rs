//! Malformed-encoding `ValueRefusal` and move-only [`protocol_products::intent_and_voucher_forms::SignedIntentProduct`] recovery checks for [`super::contract_consumer`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::declaration::{
    QuotaAllowanceFormDescriptor, SponsorshipEnvelopeFormDescriptor, SubmissionMemberDeclaration,
    SubmissionOperationKind, SubmissionPlanParameters,
};
use crate::port::{SubmissionFreshInput, SubmissionInvocationEnvelope, SubmissionKeyedRequest};

use super::contract_samples::{
    InvocationIdentity, InvocationSequence, materialize_aligned_intent, materialize_aligned_quota,
    materialize_aligned_sponsorship, materialize_malformed_quota,
    materialize_malformed_signed_intent_pair, materialize_malformed_sponsorship,
    materialize_malformed_tls, materialize_valid_tls,
};
use super::contract_types::checked_inc;
use super::contract_verify::{assert_malformed_refusal_and_recovery, build_stage_payload};
use super::interface::{SubmissionCallDeps, SubmissionCallParams};
use super::interface_contract::{SubmissionContractCheckKind, SubmissionContractError};

pub(super) struct MalformedCheckRequest<'a> {
    pub(super) declaration: &'a SubmissionMemberDeclaration,
    pub(super) call_deps: &'a SubmissionCallDeps<'a>,
    pub(super) plan_params: &'a SubmissionPlanParameters,
    pub(super) intent_action: IntentActionKind,
    pub(super) malformed_raw_bytes: Option<&'a [u8]>,
    pub(super) identity: InvocationIdentity,
    pub(super) sample_seed: u64,
    pub(super) check: SubmissionContractCheckKind,
}

pub(super) async fn run_single_malformed_check(
    req: MalformedCheckRequest<'_>,
) -> Result<(), SubmissionContractError> {
    let call_params = SubmissionCallParams {
        identifier: req.declaration.identifier(),
        plan_params: req.plan_params.clone(),
    };
    if req.plan_params.operation_kind() != SubmissionOperationKind::SubmitIntent {
        let intent_bundle = materialize_aligned_intent(
            req.plan_params,
            req.intent_action,
            req.identity,
            req.sample_seed,
            req.check,
        )?;
        let bad_tls = materialize_malformed_tls(
            req.plan_params.tls_profile_form(),
            req.sample_seed,
            req.check,
        )?;
        let payload = build_stage_payload(
            SubmissionInvocationEnvelope::ResumeByKey(SubmissionKeyedRequest {
                deduplication_key: intent_bundle.deduplication_key,
                tls_profile: bad_tls,
            }),
            req.plan_params.operation_kind(),
            req.sample_seed,
            req.identity,
        );
        return assert_malformed_refusal_and_recovery(
            req.call_deps,
            call_params,
            payload,
            None,
            req.check,
        )
        .await;
    }

    let valid_bundle = materialize_aligned_intent(
        req.plan_params,
        req.intent_action,
        req.identity,
        req.sample_seed,
        req.check,
    )?;
    let valid_tls = materialize_valid_tls(
        req.plan_params.tls_profile_form(),
        req.sample_seed,
        req.check,
    )?;
    let valid_sponsorship = match req.plan_params.sponsorship_envelope_form() {
        Some(sf) => Some(materialize_aligned_sponsorship(
            sf,
            req.plan_params,
            &valid_bundle.deduplication_key,
            req.sample_seed,
            req.check,
        )?),
        None => None,
    };
    let valid_quota = match req.plan_params.quota_allowance_form() {
        Some(qf) => Some(materialize_aligned_quota(
            qf,
            req.plan_params,
            &valid_bundle.deduplication_key,
            req.intent_action,
            req.sample_seed,
            req.check,
        )?),
        None => None,
    };

    let (fresh, expected_recovered) = match req.check {
        SubmissionContractCheckKind::MalformedSignedIntent => {
            let (bad_intent, mirror_bad) = materialize_malformed_signed_intent_pair(
                req.plan_params.signed_intent_form(),
                req.malformed_raw_bytes,
                req.sample_seed,
                req.check,
            )?;
            (
                SubmissionFreshInput {
                    signed_intent: bad_intent,
                    tls_profile: valid_tls,
                    sponsorship_envelope: valid_sponsorship,
                    quota_allowance: valid_quota,
                },
                mirror_bad,
            )
        }
        SubmissionContractCheckKind::MalformedTlsProfile => {
            let bad_tls = materialize_malformed_tls(
                req.plan_params.tls_profile_form(),
                req.sample_seed,
                req.check,
            )?;
            (
                SubmissionFreshInput {
                    signed_intent: valid_bundle.product,
                    tls_profile: bad_tls,
                    sponsorship_envelope: valid_sponsorship,
                    quota_allowance: valid_quota,
                },
                valid_bundle.mirror_product,
            )
        }
        SubmissionContractCheckKind::MalformedSponsorshipEnvelope => {
            let sf = req
                .plan_params
                .sponsorship_envelope_form()
                .unwrap_or(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster);
            let bad_sp = materialize_malformed_sponsorship(sf, req.sample_seed, req.check)?;
            (
                SubmissionFreshInput {
                    signed_intent: valid_bundle.product,
                    tls_profile: valid_tls,
                    sponsorship_envelope: Some(bad_sp),
                    quota_allowance: valid_quota,
                },
                valid_bundle.mirror_product,
            )
        }
        SubmissionContractCheckKind::MalformedQuotaAllowance => {
            let qf = req
                .plan_params
                .quota_allowance_form()
                .unwrap_or(QuotaAllowanceFormDescriptor::AllowedActions);
            let bad_quota = materialize_malformed_quota(qf, req.sample_seed, req.check)?;
            (
                SubmissionFreshInput {
                    signed_intent: valid_bundle.product,
                    tls_profile: valid_tls,
                    sponsorship_envelope: valid_sponsorship,
                    quota_allowance: Some(bad_quota),
                },
                valid_bundle.mirror_product,
            )
        }
        SubmissionContractCheckKind::ValidSubmitFresh
        | SubmissionContractCheckKind::ValidSubmitResume
        | SubmissionContractCheckKind::ValidQueryReceipt
        | SubmissionContractCheckKind::ValidProvisionalHook
        | SubmissionContractCheckKind::AcceptedCombination
        | SubmissionContractCheckKind::UnacceptedFormVariant
        | SubmissionContractCheckKind::BoundaryAtLimit
        | SubmissionContractCheckKind::BoundaryOutsideLimit
        | SubmissionContractCheckKind::NonzeroPaidSponsorshipRefusal
        | SubmissionContractCheckKind::ReplayPolicyRefusal => {
            let (bad_intent, mirror_bad) = materialize_malformed_signed_intent_pair(
                req.plan_params.signed_intent_form(),
                req.malformed_raw_bytes,
                req.sample_seed,
                req.check,
            )?;
            (
                SubmissionFreshInput {
                    signed_intent: bad_intent,
                    tls_profile: valid_tls,
                    sponsorship_envelope: valid_sponsorship,
                    quota_allowance: valid_quota,
                },
                mirror_bad,
            )
        }
    };

    let payload = build_stage_payload(
        SubmissionInvocationEnvelope::Fresh(fresh),
        SubmissionOperationKind::SubmitIntent,
        req.sample_seed,
        req.identity,
    );
    assert_malformed_refusal_and_recovery(
        req.call_deps,
        call_params,
        payload,
        Some(expected_recovered),
        req.check,
    )
    .await
}

pub(super) struct MalformedSuiteInput<'a> {
    pub(super) declaration: &'a SubmissionMemberDeclaration,
    pub(super) call_deps: &'a SubmissionCallDeps<'a>,
    pub(super) plans: &'a [SubmissionPlanParameters],
    pub(super) base_action: IntentActionKind,
    pub(super) proptest_cases: u32,
    pub(super) seed: u64,
    pub(super) sequence: &'a mut InvocationSequence,
}

pub(super) async fn run_malformed_encoding_checks(
    input: MalformedSuiteInput<'_>,
) -> Result<usize, SubmissionContractError> {
    let mut count = 0_usize;
    let mut seen_slot_profiles = BTreeSet::new();
    let submit_plans: Vec<&SubmissionPlanParameters> = input
        .plans
        .iter()
        .filter(|plan| plan.operation_kind() == SubmissionOperationKind::SubmitIntent)
        .collect();

    if submit_plans.is_empty() {
        let mut seen_tls = BTreeSet::new();
        for (idx, plan) in input.plans.iter().enumerate() {
            if !seen_tls.insert((plan.target_chain_id().namespace(), plan.tls_profile_form())) {
                continue;
            }
            for case_idx in 0..input.proptest_cases {
                let sample_seed = input
                    .seed
                    .wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_mul(307))
                    .wrapping_add(u64::from(case_idx));
                let identity = input
                    .sequence
                    .next_invocation(SubmissionContractCheckKind::MalformedTlsProfile)?;
                run_single_malformed_check(MalformedCheckRequest {
                    declaration: input.declaration,
                    call_deps: input.call_deps,
                    plan_params: plan,
                    intent_action: input.base_action,
                    malformed_raw_bytes: None,
                    identity,
                    sample_seed,
                    check: SubmissionContractCheckKind::MalformedTlsProfile,
                })
                .await?;
                checked_inc(&mut count, SubmissionContractCheckKind::MalformedTlsProfile)?;
            }
        }
        return Ok(count);
    }

    for (idx, plan) in submit_plans.iter().enumerate() {
        let key = (
            plan.signed_intent_form(),
            plan.tls_profile_form(),
            plan.sponsorship_envelope_form(),
            plan.quota_allowance_form(),
        );
        if !seen_slot_profiles.insert(key) {
            continue;
        }
        for case_idx in 0..input.proptest_cases {
            let sample_seed = input
                .seed
                .wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_mul(509))
                .wrapping_add(u64::from(case_idx));
            let slot_checks: [(SubmissionContractCheckKind, u64, bool); 4] = [
                (SubmissionContractCheckKind::MalformedSignedIntent, 0, true),
                (SubmissionContractCheckKind::MalformedTlsProfile, 1, true),
                (
                    SubmissionContractCheckKind::MalformedSponsorshipEnvelope,
                    2,
                    plan.sponsorship_envelope_form().is_some(),
                ),
                (
                    SubmissionContractCheckKind::MalformedQuotaAllowance,
                    3,
                    plan.quota_allowance_form().is_some(),
                ),
            ];
            for (check, offset, enabled) in slot_checks {
                if !enabled {
                    continue;
                }
                let identity = input.sequence.next_invocation(check)?;
                run_single_malformed_check(MalformedCheckRequest {
                    declaration: input.declaration,
                    call_deps: input.call_deps,
                    plan_params: plan,
                    intent_action: input.base_action,
                    malformed_raw_bytes: None,
                    identity,
                    sample_seed: sample_seed.wrapping_add(offset),
                    check,
                })
                .await?;
                checked_inc(&mut count, check)?;
            }
        }
    }
    Ok(count)
}
