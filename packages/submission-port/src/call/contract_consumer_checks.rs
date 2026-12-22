//! Unaccepted closed-variant and declared-bound extreme verification passes for [`super::contract_consumer`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES, SignedIntentFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::acceptance::admit_submission_composition;
use crate::declaration::{
    MAX_SPONSOR_UNITS, MAX_SUBMISSION_DEADLINE_MILLIS, MIN_SPONSOR_UNITS,
    MIN_SUBMISSION_DEADLINE_MILLIS, QuotaAllowanceFormDescriptor,
    SponsorshipEnvelopeFormDescriptor, SubmissionFinalityMode, SubmissionFundingMode,
    SubmissionMemberDeclaration, SubmissionOperationKind, SubmissionPaymentClassForm,
    SubmissionPlanParameters, SubmissionPlanParametersConstructorParams,
    SubmissionPlanParametersConstructorParamsOverrides, build_submission_plan_parameters,
};

use super::contract_samples::InvocationSequence;
use super::contract_types::{checked_inc, input_forms_for_plan};
use super::contract_verify::{ValidCaseRequest, execute_valid_case};
use super::interface::SubmissionCallDeps;
use super::interface_contract::{SubmissionContractCheckKind, SubmissionContractError};

fn plan_constructor_from(
    plan: &SubmissionPlanParameters,
) -> SubmissionPlanParametersConstructorParams {
    SubmissionPlanParametersConstructorParams {
        funding_mode: plan.funding_mode(),
        target_chain_id: plan.target_chain_id().clone(),
        signed_intent_form: plan.signed_intent_form(),
        operation_kind: plan.operation_kind(),
        payment_class: plan.payment_class(),
        sponsorship_envelope_form: plan.sponsorship_envelope_form(),
        quota_allowance_form: plan.quota_allowance_form(),
        tls_profile_form: plan.tls_profile_form(),
        minimum_confirmation_tier: plan.minimum_confirmation_tier(),
        finality_mode: plan.finality_mode(),
        replay_keying_mode: plan.replay_keying_mode(),
        max_call_payload_bytes: plan.max_call_payload_bytes(),
        deadline_millis: plan.deadline_millis(),
        max_sponsor_units: plan.max_sponsor_units(),
    }
}

fn require_acceptance_refused(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: crate::acceptance::SubmissionInputFormDescriptors,
    check: SubmissionContractCheckKind,
    count: &mut usize,
) -> Result<(), SubmissionContractError> {
    if admit_submission_composition(declaration, plan_params, input_forms).is_ok() {
        return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase { check });
    }
    checked_inc(count, check)
}

fn synthetic_chain_id_for_namespace(namespace: Caip2ChainNamespace) -> Caip2ChainId {
    let chain_id = match namespace {
        Caip2ChainNamespace::Eip155 => 8_453_u64,
        Caip2ChainNamespace::ChainPq => 512_001_u64,
    };
    build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(namespace),
        chain_id: Some(chain_id),
    })
}

fn check_unaccepted_slot_and_action_variants(
    declaration: &SubmissionMemberDeclaration,
    base_plan: &SubmissionPlanParameters,
    base_action: IntentActionKind,
    count: &mut usize,
) -> Result<(), SubmissionContractError> {
    let base_inputs = input_forms_for_plan(base_plan, base_action);

    for form in SignedIntentFormDescriptor::ALL {
        if !declaration.accepted_signed_intent_forms().contains(&form) {
            let mut inputs = base_inputs;
            inputs.signed_intent_form = form;
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::UnacceptedFormVariant,
                count,
            )?;
        }
    }

    for form in TlsProfileDescriptorFormDescriptor::ALL {
        if !declaration.accepted_tls_profile_forms().contains(&form) {
            let mut inputs = base_inputs;
            inputs.tls_profile_form = form;
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::UnacceptedFormVariant,
                count,
            )?;
        }
    }

    for form in SponsorshipEnvelopeFormDescriptor::ALL {
        if !declaration
            .accepted_sponsorship_envelope_forms()
            .contains(&form)
        {
            let mut inputs = base_inputs;
            inputs.sponsorship_envelope_form = Some(form);
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::UnacceptedFormVariant,
                count,
            )?;
        }
    }

    for form in QuotaAllowanceFormDescriptor::ALL {
        if !declaration.accepted_quota_allowance_forms().contains(&form) {
            let mut inputs = base_inputs;
            inputs.quota_allowance_form = Some(form);
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::UnacceptedFormVariant,
                count,
            )?;
        }
    }

    for action in IntentActionKind::ALL {
        if !declaration.accepted_actions().contains(&action) {
            let mut inputs = base_inputs;
            inputs.intent_action = action;
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::UnacceptedFormVariant,
                count,
            )?;
        }
    }

    for mode in ReplayKeyingModeIdentifier::ALL {
        if mode != ReplayKeyingModeIdentifier::IntentCounter {
            let mut bad_plan_params = plan_constructor_from(base_plan);
            bad_plan_params.replay_keying_mode = mode;
            if SubmissionPlanParameters::try_new(bad_plan_params).is_ok() {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: SubmissionContractCheckKind::ReplayPolicyRefusal,
                });
            }
            checked_inc(count, SubmissionContractCheckKind::ReplayPolicyRefusal)?;
            let mut inputs = base_inputs;
            inputs.replay_keying_mode = mode;
            require_acceptance_refused(
                declaration,
                base_plan,
                inputs,
                SubmissionContractCheckKind::ReplayPolicyRefusal,
                count,
            )?;
        }
    }

    let secret_cred = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_key = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let rejected_single_use_forms = [
        SingleUseFormDescriptor::Unscoped {
            secret_form: secret_cred,
        },
        SingleUseFormDescriptor::AssetScoped {
            secret_form: secret_cred,
        },
        SingleUseFormDescriptor::EntitlementScoped {
            secret_form: secret_key,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            declared_byte_length: 64,
        },
    ];
    for bad_su in rejected_single_use_forms {
        let mut inputs = base_inputs;
        inputs.signed_intent_single_use_form = Some(bad_su);
        require_acceptance_refused(
            declaration,
            base_plan,
            inputs,
            SubmissionContractCheckKind::UnacceptedFormVariant,
            count,
        )?;
    }

    Ok(())
}

pub(super) fn run_unaccepted_variant_checks(
    declaration: &SubmissionMemberDeclaration,
    base_plan: &SubmissionPlanParameters,
    base_action: IntentActionKind,
) -> Result<usize, SubmissionContractError> {
    let mut count = 0_usize;
    check_unaccepted_slot_and_action_variants(declaration, base_plan, base_action, &mut count)?;

    for payment_class in SubmissionPaymentClassForm::ALL {
        if !declaration
            .accepted_payment_classes()
            .contains(&payment_class)
        {
            let check = if payment_class.is_nonzero_paid()
                && declaration.funding_mode() == SubmissionFundingMode::Sponsored
            {
                SubmissionContractCheckKind::NonzeroPaidSponsorshipRefusal
            } else {
                SubmissionContractCheckKind::UnacceptedFormVariant
            };
            let mut params_c = plan_constructor_from(base_plan);
            params_c.payment_class = payment_class;
            if payment_class.is_nonzero_paid() {
                params_c.minimum_confirmation_tier = SettlementTierIdentifier::Soft;
            }
            if let Ok(candidate_plan) = SubmissionPlanParameters::try_new(params_c) {
                let inputs = input_forms_for_plan(&candidate_plan, base_action);
                require_acceptance_refused(
                    declaration,
                    &candidate_plan,
                    inputs,
                    check,
                    &mut count,
                )?;
            } else {
                checked_inc(&mut count, check)?;
            }
            if payment_class.is_nonzero_paid()
                && declaration.funding_mode() == SubmissionFundingMode::Sponsored
            {
                let paid_plan = build_submission_plan_parameters(
                    SubmissionPlanParametersConstructorParamsOverrides {
                        funding_mode: Some(SubmissionFundingMode::SelfFunded),
                        target_chain_id: Some(base_plan.target_chain_id().clone()),
                        signed_intent_form: Some(base_plan.signed_intent_form()),
                        operation_kind: Some(base_plan.operation_kind()),
                        payment_class: Some(payment_class),
                        sponsorship_envelope_form: Some(None),
                        quota_allowance_form: Some(None),
                        tls_profile_form: Some(base_plan.tls_profile_form()),
                        minimum_confirmation_tier: Some(SettlementTierIdentifier::Soft),
                        finality_mode: Some(base_plan.finality_mode()),
                        max_sponsor_units: Some(0),
                        ..Default::default()
                    },
                );
                let inputs = input_forms_for_plan(&paid_plan, base_action);
                require_acceptance_refused(declaration, &paid_plan, inputs, check, &mut count)?;
            }
        }
    }

    for op in SubmissionOperationKind::ALL {
        if !declaration.supported_operations().contains(&op) {
            let finality_mode = match op {
                SubmissionOperationKind::SubmitIntent => SubmissionFinalityMode::Terminal,
                SubmissionOperationKind::QueryReceipt => SubmissionFinalityMode::Resumable,
                SubmissionOperationKind::CompensateProvisional
                | SubmissionOperationKind::FinalizeProvisional => {
                    SubmissionFinalityMode::Compensable
                }
            };
            let mut params_c = plan_constructor_from(base_plan);
            params_c.operation_kind = op;
            params_c.finality_mode = finality_mode;
            if let Ok(unaccepted_op_plan) = SubmissionPlanParameters::try_new(params_c) {
                let inputs = input_forms_for_plan(&unaccepted_op_plan, base_action);
                require_acceptance_refused(
                    declaration,
                    &unaccepted_op_plan,
                    inputs,
                    SubmissionContractCheckKind::UnacceptedFormVariant,
                    &mut count,
                )?;
            }
        }
    }

    for tier in SettlementTierIdentifier::ALL {
        if !declaration.supported_confirmation_tiers().contains(&tier) {
            let mut params_c = plan_constructor_from(base_plan);
            params_c.minimum_confirmation_tier = tier;
            if !tier.satisfies_minimum(SettlementTierIdentifier::Soft) {
                params_c.payment_class = SubmissionPaymentClassForm::ZeroPricedFreePath;
            }
            if let Ok(unaccepted_tier_plan) = SubmissionPlanParameters::try_new(params_c) {
                let inputs = input_forms_for_plan(&unaccepted_tier_plan, base_action);
                require_acceptance_refused(
                    declaration,
                    &unaccepted_tier_plan,
                    inputs,
                    SubmissionContractCheckKind::UnacceptedFormVariant,
                    &mut count,
                )?;
            }
        }
    }

    for ns in Caip2ChainNamespace::ALL {
        if !declaration.accepted_chain_namespaces().contains(&ns) {
            let chain_id = synthetic_chain_id_for_namespace(ns);
            let intent_form = match ns {
                Caip2ChainNamespace::Eip155 => SignedIntentFormDescriptor::EvmEip712,
                Caip2ChainNamespace::ChainPq => SignedIntentFormDescriptor::PqNativeMlDsa87,
            };
            let sponsorship_form = match declaration.funding_mode() {
                SubmissionFundingMode::SelfFunded => None,
                SubmissionFundingMode::Sponsored => match ns {
                    Caip2ChainNamespace::Eip155 => {
                        Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster)
                    }
                    Caip2ChainNamespace::ChainPq => {
                        Some(SponsorshipEnvelopeFormDescriptor::ChainPqNativeMlDsa87)
                    }
                },
            };
            let mut params_c = plan_constructor_from(base_plan);
            params_c.target_chain_id = chain_id;
            params_c.signed_intent_form = intent_form;
            params_c.sponsorship_envelope_form = sponsorship_form;
            if let Ok(unaccepted_ns_plan) = SubmissionPlanParameters::try_new(params_c) {
                let inputs = input_forms_for_plan(&unaccepted_ns_plan, base_action);
                require_acceptance_refused(
                    declaration,
                    &unaccepted_ns_plan,
                    inputs,
                    SubmissionContractCheckKind::UnacceptedFormVariant,
                    &mut count,
                )?;
            }
        }
    }

    Ok(count)
}

pub(super) async fn run_boundary_checks(
    declaration: &SubmissionMemberDeclaration,
    call_deps: &SubmissionCallDeps<'_>,
    base_plan: &SubmissionPlanParameters,
    base_action: IntentActionKind,
    seed: u64,
    sequence: &mut InvocationSequence,
) -> Result<usize, SubmissionContractError> {
    let mut count = 0_usize;

    // 1. At-bound acceptance + execution
    let mut at_bound_specs: Vec<SubmissionPlanParametersConstructorParams> = Vec::new();
    let mut min_payload = plan_constructor_from(base_plan);
    min_payload.max_call_payload_bytes = MIN_INTENT_CALL_PAYLOAD_BYTES;
    at_bound_specs.push(min_payload);

    let mut max_payload = plan_constructor_from(base_plan);
    max_payload.max_call_payload_bytes = declaration.max_call_payload_bytes();
    at_bound_specs.push(max_payload);

    let mut min_deadline = plan_constructor_from(base_plan);
    min_deadline.deadline_millis = MIN_SUBMISSION_DEADLINE_MILLIS;
    at_bound_specs.push(min_deadline);

    let mut max_deadline = plan_constructor_from(base_plan);
    max_deadline.deadline_millis = MAX_SUBMISSION_DEADLINE_MILLIS;
    at_bound_specs.push(max_deadline);

    if declaration.funding_mode() == SubmissionFundingMode::Sponsored {
        let mut min_units = plan_constructor_from(base_plan);
        min_units.max_sponsor_units = MIN_SPONSOR_UNITS;
        at_bound_specs.push(min_units);

        let mut max_units = plan_constructor_from(base_plan);
        max_units.max_sponsor_units = declaration.max_sponsor_units();
        at_bound_specs.push(max_units);
    }

    for (idx, spec) in at_bound_specs.into_iter().enumerate() {
        let plan = SubmissionPlanParameters::try_new(spec)
            .map_err(SubmissionContractError::Declaration)?;
        let sample_seed = seed.wrapping_add(u64::try_from(idx).unwrap_or(0).wrapping_add(500));
        let identity = sequence.next_invocation(SubmissionContractCheckKind::BoundaryAtLimit)?;
        execute_valid_case(ValidCaseRequest {
            declaration,
            call_deps,
            plan_params: &plan,
            intent_action: base_action,
            use_resume_envelope: false,
            identity,
            sample_seed,
            check: SubmissionContractCheckKind::BoundaryAtLimit,
        })
        .await?;
        checked_inc(&mut count, SubmissionContractCheckKind::BoundaryAtLimit)?;
    }

    // 2. Just-outside-bound refusals
    let outside_check = SubmissionContractCheckKind::BoundaryOutsideLimit;

    // max_call_payload_bytes = 0
    let mut zero_payload = plan_constructor_from(base_plan);
    zero_payload.max_call_payload_bytes = 0;
    if SubmissionPlanParameters::try_new(zero_payload).is_ok() {
        return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
            check: outside_check,
        });
    }
    checked_inc(&mut count, outside_check)?;

    // max_call_payload_bytes = declaration.max_call_payload_bytes() + 1
    let mut over_payload = plan_constructor_from(base_plan);
    over_payload.max_call_payload_bytes = declaration.max_call_payload_bytes().saturating_add(1);
    if over_payload.max_call_payload_bytes <= MAX_INTENT_CALL_PAYLOAD_BYTES {
        let over_plan = SubmissionPlanParameters::try_new(over_payload)
            .map_err(SubmissionContractError::Declaration)?;
        let inputs = input_forms_for_plan(&over_plan, base_action);
        require_acceptance_refused(declaration, &over_plan, inputs, outside_check, &mut count)?;
    } else if SubmissionPlanParameters::try_new(over_payload).is_ok() {
        return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
            check: outside_check,
        });
    } else {
        checked_inc(&mut count, outside_check)?;
    }

    // deadline_millis below MIN and above MAX
    for bad_deadline in [
        MIN_SUBMISSION_DEADLINE_MILLIS.saturating_sub(1),
        MAX_SUBMISSION_DEADLINE_MILLIS.saturating_add(1),
    ] {
        let mut bad_dl = plan_constructor_from(base_plan);
        bad_dl.deadline_millis = bad_deadline;
        if SubmissionPlanParameters::try_new(bad_dl).is_ok() {
            return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                check: outside_check,
            });
        }
        checked_inc(&mut count, outside_check)?;
    }

    // max_sponsor_units outside bounds
    match declaration.funding_mode() {
        SubmissionFundingMode::SelfFunded => {
            let mut bad_sf_units = plan_constructor_from(base_plan);
            bad_sf_units.max_sponsor_units = 1;
            if SubmissionPlanParameters::try_new(bad_sf_units).is_ok() {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: outside_check,
                });
            }
            checked_inc(&mut count, outside_check)?;
        }
        SubmissionFundingMode::Sponsored => {
            let mut zero_sp_units = plan_constructor_from(base_plan);
            zero_sp_units.max_sponsor_units = 0;
            if SubmissionPlanParameters::try_new(zero_sp_units).is_ok() {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: outside_check,
                });
            }
            checked_inc(&mut count, outside_check)?;

            let mut over_sp_units = plan_constructor_from(base_plan);
            over_sp_units.max_sponsor_units = declaration.max_sponsor_units().saturating_add(1);
            if over_sp_units.max_sponsor_units <= MAX_SPONSOR_UNITS {
                let over_plan = SubmissionPlanParameters::try_new(over_sp_units)
                    .map_err(SubmissionContractError::Declaration)?;
                let inputs = input_forms_for_plan(&over_plan, base_action);
                require_acceptance_refused(
                    declaration,
                    &over_plan,
                    inputs,
                    outside_check,
                    &mut count,
                )?;
            } else if SubmissionPlanParameters::try_new(over_sp_units).is_ok() {
                return Err(SubmissionContractError::AcceptanceAdmittedInvalidCase {
                    check: outside_check,
                });
            } else {
                checked_inc(&mut count, outside_check)?;
            }
        }
    }

    // tls_zero_rtt_disabled == false (XA-11)
    let mut bad_zero_rtt = input_forms_for_plan(base_plan, base_action);
    bad_zero_rtt.tls_zero_rtt_disabled = false;
    require_acceptance_refused(
        declaration,
        base_plan,
        bad_zero_rtt,
        outside_check,
        &mut count,
    )?;

    Ok(count)
}
