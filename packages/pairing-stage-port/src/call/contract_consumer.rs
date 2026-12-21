//! Reusable four-slot `Send`-future consumer-contract runner (`run_pairing_stage_consumer_contract`) verifying accepted related-session tuples, exact declared bounds, unaccepted closed form-descriptor refusals, outside-declared-bound refusals, shrinking malformed-encoding refusals across all `9` product slots, `ValueRefusal` disposition, and constant-time move-only single-use recovery (`IW-05`, `XA-02`, `X33`).

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;

use crate::declaration::{
    MAX_SYNCED_RECIPIENT_SECRET_FORMS, MIN_PAIRING_SESSION_NONCE, PairingSessionFormDescriptor,
    PairingStagePlanParams, PairingStagePlanParamsConstructorParams, RecipientDeliverySecretForm,
    VerifiedAdmissionSettlementTier,
};

use super::contract_consumer_cases::{
    OutsideBoundKind, UnacceptedDescriptorKind, apply_outside_bound_mutation,
    apply_unaccepted_descriptor_mutation, expected_recovery_for_payload,
};
use super::contract_consumer_eval::{
    AcceptedRunSpec, MalformedRunSpec, build_standalone_pair_from_regression,
    default_regression_for_plan, replay_consumer_regression, run_and_shrink_accepted_case,
    run_and_shrink_malformed_slot_case, verify_negative_call,
};
use super::contract_shared::{
    derive_case_seed, enumerate_admitted_plan_combinations, validate_contract_config,
};
use super::interface::PairingStageCallDeps;
use super::interface_contract::{
    PairingConsumerContractCheck, PairingMalformedProductSlot, PairingStageConsumerContractError,
    PairingStageConsumerContractFn, PairingStageConsumerContractFuture,
    PairingStageConsumerContractParams, PairingStageConsumerContractPayload,
    PairingStageConsumerContractSuccessReturn,
};

fn find_plan_for_malformed_slot(
    admitted_plans: &[PairingStagePlanParams],
    slot: PairingMalformedProductSlot,
) -> Option<&PairingStagePlanParams> {
    let preferred_session = match slot {
        PairingMalformedProductSlot::Principal
        | PairingMalformedProductSlot::IdentityPqAnchor
        | PairingMalformedProductSlot::ReaderCommitment => {
            PairingSessionFormDescriptor::ReaderBootstrapPrepare
        }
        PairingMalformedProductSlot::RootCommitment
        | PairingMalformedProductSlot::EphemeralPublicKey
        | PairingMalformedProductSlot::DeviceBindingPop
        | PairingMalformedProductSlot::HedgedWrapCoins => {
            PairingSessionFormDescriptor::RootChallengeEncapsulate
        }
        PairingMalformedProductSlot::PairwiseEnvelope => {
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets
        }
        PairingMalformedProductSlot::RecipientBundleEntry => {
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets
        }
    };
    admitted_plans
        .iter()
        .find(|p| p.session_form() == preferred_session)
        .or_else(|| {
            if matches!(slot, PairingMalformedProductSlot::HedgedWrapCoins) {
                admitted_plans.iter().find(|p| {
                    p.session_form() == PairingSessionFormDescriptor::RootConfirmAndWrapSecrets
                        && p.commit_reveal_form()
                            == crate::declaration::PairingCommitRevealFormDescriptor::ScannedQr512Commitment
                })
            } else {
                None
            }
        })
}

fn max_bundle_plan_from_admitted(
    params: &PairingStageConsumerContractParams,
    base_plan: &PairingStagePlanParams,
) -> Option<PairingStagePlanParams> {
    let mut forms: BTreeSet<RecipientDeliverySecretForm> = BTreeSet::new();
    for &sf in params.declaration.accepted_recipient_secret_forms() {
        let stmt =
            CompatibilityStatementFormDescriptor::from_capability_choice(sf.capability_choice());
        if params
            .release_compatibility_form
            .admits_statement_form(stmt)
            && base_plan
                .chain_forms()
                .admits_capability_choice(sf.capability_choice())
            && forms.len() < MAX_SYNCED_RECIPIENT_SECRET_FORMS
        {
            forms.insert(sf);
        }
    }
    if forms.is_empty() {
        return None;
    }
    PairingStagePlanParams::try_new(PairingStagePlanParamsConstructorParams {
        kem_suite: base_plan.kem_suite(),
        commit_reveal_form: base_plan.commit_reveal_form(),
        sas_confirmation_form: base_plan.sas_confirmation_form(),
        session_form: base_plan.session_form(),
        chain_forms: base_plan.chain_forms(),
        pq_anchor_form: base_plan.pq_anchor_form(),
        minimum_admission_tier: base_plan.minimum_admission_tier(),
        synced_recipient_secret_forms: forms,
    })
    .ok()
}

/// Reusable four-slot `Send`-future consumer-contract runner verifying accepted related sessions, exact declared bounds, unaccepted closed descriptors, outside-declared-bound refusals, shrinking malformed-encoding refusals across all `9` product slots, `ValueRefusal` disposition, and constant-time move-only single-use recovery (`IW-05`, `XA-02`, `X33`).
pub fn run_pairing_stage_consumer_contract<'a>(
    deps: &'a PairingStageCallDeps,
    params: PairingStageConsumerContractParams,
    payload: PairingStageConsumerContractPayload,
) -> PairingStageConsumerContractFuture<'a> {
    Box::pin(async move {
        validate_contract_config(
            params.cases_per_combination,
            payload.persisted_regressions.len(),
            payload
                .persisted_regressions
                .iter()
                .map(|r| r.shrink_trace.len()),
        )
        .map_err(PairingStageConsumerContractError::InvalidContractConfig)?;

        let admitted_plans = enumerate_admitted_plan_combinations(
            &params.declaration,
            params.release_compatibility_form,
        );
        if admitted_plans.is_empty() {
            return Err(
                PairingStageConsumerContractError::NoAdmittedPlanCombinations {
                    release_compatibility_form: params.release_compatibility_form,
                },
            );
        }

        let mut replayed_regressions: u32 = 0;
        let mut verified_accepted_cases: u32 = 0;
        let mut verified_unaccepted_descriptor_refusals: u32 = 0;
        let mut verified_boundary_cases: u32 = 0;
        let mut verified_malformed_value_refusals: u32 = 0;

        for regression in &payload.persisted_regressions {
            replay_consumer_regression(deps, &params, regression)
                .await
                .map_err(|err| *err)?;
            replayed_regressions = replayed_regressions.saturating_add(1);
        }

        // 1. AcceptedRelatedSessionForms across all admitted plans.
        for (combo_idx, plan_params) in admitted_plans.iter().enumerate() {
            for case_idx in 0..params.cases_per_combination {
                let case_seed =
                    derive_case_seed(params.seed_bytes, 0x4143_4350, combo_idx, case_idx);
                run_and_shrink_accepted_case(
                    deps,
                    &params,
                    AcceptedRunSpec {
                        check: PairingConsumerContractCheck::AcceptedRelatedSessionForms,
                        plan_params,
                        observed_tier: plan_params.minimum_admission_tier(),
                        explicit_session_nonce: MIN_PAIRING_SESSION_NONCE,
                        minimum_unspent_session_nonce: MIN_PAIRING_SESSION_NONCE,
                        case_seed,
                        initial_shrink_trace: Vec::new(),
                        shrink_on_failure: true,
                    },
                )
                .await
                .map_err(|err| *err)?;
                verified_accepted_cases = verified_accepted_cases.saturating_add(1);
            }
        }

        // 2. AtDeclaredBoundsAcceptance: min/max nonce, min/max confirmed tier, min/max bundle cardinality.
        if let Some(first_plan) = admitted_plans.first() {
            let boundary_specs = [
                (
                    first_plan.clone(),
                    first_plan.minimum_admission_tier(),
                    MIN_PAIRING_SESSION_NONCE,
                ),
                (
                    first_plan.clone(),
                    VerifiedAdmissionSettlementTier::Settled,
                    u64::MAX,
                ),
            ];
            for (idx, (plan, tier, nonce)) in boundary_specs.into_iter().enumerate() {
                let case_seed = derive_case_seed(params.seed_bytes, 0x424E_4453, idx, 0);
                run_and_shrink_accepted_case(
                    deps,
                    &params,
                    AcceptedRunSpec {
                        check: PairingConsumerContractCheck::AtDeclaredBoundsAcceptance,
                        plan_params: &plan,
                        observed_tier: tier,
                        explicit_session_nonce: nonce,
                        minimum_unspent_session_nonce: nonce,
                        case_seed,
                        initial_shrink_trace: Vec::new(),
                        shrink_on_failure: true,
                    },
                )
                .await
                .map_err(|err| *err)?;
                verified_boundary_cases = verified_boundary_cases.saturating_add(1);
            }
            if let Some(wrap_plan) = admitted_plans.iter().find(|p| {
                p.session_form() == PairingSessionFormDescriptor::RootConfirmAndWrapSecrets
            }) && let Some(max_plan) = max_bundle_plan_from_admitted(&params, wrap_plan)
            {
                let case_seed = derive_case_seed(params.seed_bytes, 0x424E_4453, 99, 0);
                run_and_shrink_accepted_case(
                    deps,
                    &params,
                    AcceptedRunSpec {
                        check: PairingConsumerContractCheck::AtDeclaredBoundsAcceptance,
                        plan_params: &max_plan,
                        observed_tier: max_plan.minimum_admission_tier(),
                        explicit_session_nonce: MIN_PAIRING_SESSION_NONCE,
                        minimum_unspent_session_nonce: MIN_PAIRING_SESSION_NONCE,
                        case_seed,
                        initial_shrink_trace: Vec::new(),
                        shrink_on_failure: true,
                    },
                )
                .await
                .map_err(|err| *err)?;
                verified_boundary_cases = verified_boundary_cases.saturating_add(1);
            }
        }

        // 3. UnacceptedDescriptorRefusal across all unaccepted descriptor kinds on representative admitted plans.
        for (plan_idx, plan_params) in admitted_plans.iter().take(4).enumerate() {
            for (kind_idx, kind) in UnacceptedDescriptorKind::ALL.into_iter().enumerate() {
                let case_seed = derive_case_seed(
                    params.seed_bytes,
                    0x554E_4143,
                    plan_idx.saturating_mul(16).saturating_add(kind_idx),
                    0,
                );
                let regression = default_regression_for_plan(
                    PairingConsumerContractCheck::UnacceptedDescriptorRefusal,
                    plan_params,
                    None,
                    case_seed,
                    Vec::new(),
                );
                let (mut test_payload, mut snap_payload) =
                    build_standalone_pair_from_regression(&regression).map_err(|err| *err)?;
                let applied =
                    apply_unaccepted_descriptor_mutation(plan_params, kind, &mut test_payload)
                        .map_err(
                            |detail| PairingStageConsumerContractError::GeneratorFailure { detail },
                        )?;
                if !applied {
                    continue;
                }
                let _ = apply_unaccepted_descriptor_mutation(plan_params, kind, &mut snap_payload)
                    .map_err(
                        |detail| PairingStageConsumerContractError::GeneratorFailure { detail },
                    )?;
                let expected = expected_recovery_for_payload(snap_payload);
                verify_negative_call(deps, &params, &regression, test_payload, expected)
                    .await
                    .map_err(|err| *err)?;
                verified_unaccepted_descriptor_refusals =
                    verified_unaccepted_descriptor_refusals.saturating_add(1);
            }
        }

        // 4. OutsideDeclaredBoundsRefusal across all outside-bound kinds on representative admitted plans.
        for (plan_idx, plan_params) in admitted_plans.iter().take(4).enumerate() {
            for (kind_idx, kind) in OutsideBoundKind::ALL.into_iter().enumerate() {
                let case_seed = derive_case_seed(
                    params.seed_bytes,
                    0x4F55_5442,
                    plan_idx.saturating_mul(16).saturating_add(kind_idx),
                    0,
                );
                let mut regression = default_regression_for_plan(
                    PairingConsumerContractCheck::OutsideDeclaredBoundsRefusal,
                    plan_params,
                    None,
                    case_seed,
                    Vec::new(),
                );
                let (mut test_payload, mut snap_payload) =
                    build_standalone_pair_from_regression(&regression).map_err(|err| *err)?;
                if !apply_outside_bound_mutation(plan_params, kind, &mut test_payload) {
                    continue;
                }
                let _ = apply_outside_bound_mutation(plan_params, kind, &mut snap_payload);
                let expected = expected_recovery_for_payload(snap_payload);
                regression.observed_settlement_tier =
                    test_payload.metadata.observed_admission_settlement_tier;
                regression.replay_keying_mode = test_payload.metadata.replay_keying_mode;
                regression.requested_session_kdf = test_payload.metadata.requested_session_kdf;
                regression.minimum_unspent_session_nonce =
                    test_payload.metadata.minimum_unspent_session_nonce;
                verify_negative_call(deps, &params, &regression, test_payload, expected)
                    .await
                    .map_err(|err| *err)?;
                verified_boundary_cases = verified_boundary_cases.saturating_add(1);
            }
        }

        // 5. MalformedEncodingValueRefusal across all 9 PairingMalformedProductSlots with shrinking.
        for (slot_idx, slot) in PairingMalformedProductSlot::ALL.into_iter().enumerate() {
            let Some(plan_params) = find_plan_for_malformed_slot(&admitted_plans, slot) else {
                continue;
            };
            for case_idx in 0..params.cases_per_combination {
                let case_seed =
                    derive_case_seed(params.seed_bytes, 0x4D41_4C46, slot_idx, case_idx);
                let applied = run_and_shrink_malformed_slot_case(
                    deps,
                    &params,
                    MalformedRunSpec {
                        plan_params,
                        slot,
                        case_seed,
                        initial_shrink_trace: Vec::new(),
                        shrink_on_failure: true,
                    },
                )
                .await
                .map_err(|err| *err)?;
                if applied {
                    verified_malformed_value_refusals =
                        verified_malformed_value_refusals.saturating_add(1);
                }
            }
        }

        Ok(PairingStageConsumerContractSuccessReturn {
            replayed_regressions,
            verified_accepted_cases,
            verified_unaccepted_descriptor_refusals,
            verified_boundary_cases,
            verified_malformed_value_refusals,
        })
    })
}

const _: PairingStageConsumerContractFn = run_pairing_stage_consumer_contract;
