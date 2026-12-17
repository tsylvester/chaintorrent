//! Reusable async consumer contract test runner [`run_kem_consumer_contract`] with persisted regression replay and synchronous shrinking for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use proptest::prelude::{BoxedStrategy, Strategy};
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, arb_capsule_product_for_form,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
    arb_credential_product_for_form, arb_issuance_secret_product_for_form,
    arb_parameter_set_product_for_form, arb_single_use_credential_product_for_form,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{arb_deployment_id, arb_parameter_set_digest};
use protocol_products::piece_geometry::{GroupIndex, GroupIndexConstructorParams};

use crate::declaration::{KemIdentifier, KemMemberDeclaration, KemOperation, KemStagePlanParams};
use crate::port::{
    KemDecapsulateInput, KemEncapsulateCoinSource, KemEncapsulateInput, KemIssueInput,
    KemPortInput, KemPublisherCapsuleSeed, KemPublisherSetupSeed, KemReissueInput, KemSetupInput,
    KemSetupSeedSource,
};

use super::interface::{
    ConsumerCaseReturn, ConsumerShrinkFailure, ConsumerStepOutcomeReturn, KemConsumerContractCheck,
    KemConsumerContractDeps, KemConsumerContractError, KemConsumerContractFuture,
    KemConsumerContractParams, KemConsumerContractPayload, KemConsumerContractReturn,
    KemConsumerContractSuccessReturn, KemContractCaseKind, KemContractRegressionCase,
    KemPortMember,
};
use super::mock_consumer_contract_checks::{
    assert_refused_with_recovery, check_byte_bound_extremes, extract_expected_unconsumed,
    invoke_member_direct,
};
use super::mock_generators::{
    arb_kem_identity_binding_for_member_scope, arb_kem_port_input_for_plan,
    arb_kem_stage_plan_params_for_member, arb_unaccepted_kem_stage_plan_params_for_member,
    distinct_digest, rebind_capsule_digest, rebind_credential_digest,
    rebind_issuance_secret_digest, rebind_parameter_set_digest,
    rebind_single_use_credential_digest,
};
use super::mock_malformed_generators::{
    arb_malformed_kem_port_input_for_plan, arb_wrong_publisher_seed_wrapper, sample_pair_at_step,
    sample_strategy_at_step,
};
use super::mock_negative_generators::arb_unaccepted_descriptor_kem_port_input_for_plan;

const MAX_CONSUMER_SHRINK_STEPS: u32 = 16;

const fn input_operation(input: &KemPortInput) -> KemOperation {
    match input {
        KemPortInput::Setup(_) => KemOperation::Setup,
        KemPortInput::Issue(_) => KemOperation::Issue,
        KemPortInput::Reissue(_) => KemOperation::Reissue,
        KemPortInput::Encapsulate(_) => KemOperation::Encapsulate,
        KemPortInput::Decapsulate(_) => KemOperation::Decapsulate,
    }
}

fn arb_wrong_seed_input_for_plan(
    identifier: KemIdentifier,
    plan_params: KemStagePlanParams,
) -> BoxedStrategy<KemPortInput> {
    let form = identifier
        .resolve_credential_form(plan_params.identity_scope)
        .unwrap_or_else(|_| identifier.admitted_credential_forms()[0]);
    let ps_form = ParameterSetFormDescriptor::from_credential_form(form);
    match plan_params.operation {
        KemOperation::Encapsulate => {
            let group_zero = GroupIndex::try_new(GroupIndexConstructorParams { index: 0 })
                .expect("zero GroupIndex constructs validly");
            (
                arb_parameter_set_product_for_form(ps_form),
                arb_deployment_id(),
                arb_wrong_publisher_seed_wrapper(),
            )
                .prop_map(
                    move |(parameter_set, deployment_id, asset_derivation_seed)| {
                        KemPortInput::Encapsulate(KemEncapsulateInput {
                            parameter_set,
                            deployment_id,
                            coin_source: KemEncapsulateCoinSource::PublisherDerived(
                                KemPublisherCapsuleSeed {
                                    asset_derivation_seed,
                                    piece_group_index: group_zero,
                                },
                            ),
                        })
                    },
                )
                .boxed()
        }
        KemOperation::Setup
        | KemOperation::Issue
        | KemOperation::Reissue
        | KemOperation::Decapsulate => arb_wrong_publisher_seed_wrapper()
            .prop_map(|asset_derivation_seed| {
                KemPortInput::Setup(KemSetupInput {
                    seed_source: KemSetupSeedSource::PublisherDerived(KemPublisherSetupSeed {
                        asset_derivation_seed,
                    }),
                })
            })
            .boxed(),
    }
}

fn arb_cross_slot_mismatch_input_for_plan(
    identifier: KemIdentifier,
    plan_params: KemStagePlanParams,
) -> BoxedStrategy<KemPortInput> {
    let form = identifier
        .resolve_credential_form(plan_params.identity_scope)
        .unwrap_or_else(|_| identifier.admitted_credential_forms()[0]);
    let ps_form = ParameterSetFormDescriptor::from_credential_form(form);
    let is_form = IssuanceSecretFormDescriptor::from_credential_form(form);
    let cred_form = CredentialProductFormDescriptor::from_credential_form(form);
    let cap_form = CapsuleFormDescriptor::from_credential_form(form);
    let binding = arb_kem_identity_binding_for_member_scope(identifier, form.identity_scope());

    match plan_params.operation {
        KemOperation::Reissue => (
            arb_parameter_set_digest(),
            arb_parameter_set_product_for_form(ps_form),
            arb_single_use_credential_product_for_form(cred_form),
            binding,
        )
            .prop_map(|(digest, raw_ps, raw_src, identity_binding)| {
                let other = distinct_digest(&digest);
                KemPortInput::Reissue(KemReissueInput {
                    parameter_set: rebind_parameter_set_digest(&raw_ps, digest),
                    source_credential: rebind_single_use_credential_digest(&raw_src, other),
                    identity_binding,
                })
            })
            .boxed(),
        KemOperation::Decapsulate => (
            arb_parameter_set_digest(),
            arb_parameter_set_product_for_form(ps_form),
            arb_credential_product_for_form(cred_form),
            arb_capsule_product_for_form(cap_form),
            binding,
        )
            .prop_map(|(digest, raw_ps, raw_cred, raw_cap, identity_binding)| {
                let other = distinct_digest(&digest);
                KemPortInput::Decapsulate(KemDecapsulateInput {
                    parameter_set: rebind_parameter_set_digest(&raw_ps, digest.clone()),
                    credential: rebind_credential_digest(&raw_cred, other),
                    capsule: rebind_capsule_digest(&raw_cap, digest),
                    identity_binding,
                })
            })
            .boxed(),
        KemOperation::Setup | KemOperation::Issue | KemOperation::Encapsulate => (
            arb_parameter_set_digest(),
            arb_parameter_set_product_for_form(ps_form),
            arb_issuance_secret_product_for_form(is_form),
            binding,
        )
            .prop_map(|(digest, raw_ps, raw_is, identity_binding)| {
                let other = distinct_digest(&digest);
                KemPortInput::Issue(KemIssueInput {
                    parameter_set: rebind_parameter_set_digest(&raw_ps, digest),
                    issuance_secret: rebind_issuance_secret_digest(&raw_is, other),
                    identity_binding,
                })
            })
            .boxed(),
    }
}

async fn execute_single_consumer_case(
    member: &KemPortMember,
    declaration: &KemMemberDeclaration,
    base_case: &KemContractRegressionCase,
    shrink_step: u32,
) -> ConsumerStepOutcomeReturn {
    let mut regression = base_case.clone();
    regression.shrink_step = shrink_step;
    let identifier = declaration.identifier();
    let idempotency_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let plan_params = KemStagePlanParams {
        operation: regression.operation,
        identity_scope: regression.identity_scope,
        delivery_purpose: regression.delivery_purpose,
    };

    match regression.case_kind {
        KemContractCaseKind::ValidLifecycleAndRelatedTuples => {
            let sampled = sample_strategy_at_step(
                arb_kem_port_input_for_plan(identifier, plan_params),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            invoke_member_direct(member, plan_params, idempotency_key, sampled.value)
                .await
                .map(|()| advanced_all)
                .map_err(|err| ConsumerShrinkFailure {
                    error: KemConsumerContractError::AcceptedTupleRejected {
                        check: KemConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed,
                        disposition: err.disposition(),
                        minimized_regression: Box::new(regression),
                    },
                    advanced_all,
                })
        }
        KemContractCaseKind::UnsupportedScopeOrEntitlementGrant => {
            let sampled = sample_pair_at_step(
                arb_kem_port_input_for_plan(identifier, plan_params),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            let exec_op = input_operation(&sampled.first);
            let expected_unconsumed = extract_expected_unconsumed(sampled.second);
            let check = KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused;
            let outcome =
                invoke_member_direct(member, plan_params, idempotency_key, sampled.first).await;
            assert_refused_with_recovery(
                check,
                exec_op,
                &regression,
                outcome,
                expected_unconsumed,
                KemConsumerContractError::UnacceptedFormOrGrantAdmitted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            )
            .map(|()| advanced_all)
            .map_err(|error| ConsumerShrinkFailure {
                error,
                advanced_all,
            })
        }
        KemContractCaseKind::UnacceptedSlotDescriptor => {
            let sampled = sample_pair_at_step(
                arb_unaccepted_descriptor_kem_port_input_for_plan(identifier, plan_params),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            let exec_op = input_operation(&sampled.first);
            let expected_unconsumed = extract_expected_unconsumed(sampled.second);
            let check = KemConsumerContractCheck::UnacceptedSlotDescriptorsRefusedWithRecovery;
            let outcome =
                invoke_member_direct(member, plan_params, idempotency_key, sampled.first).await;
            assert_refused_with_recovery(
                check,
                exec_op,
                &regression,
                outcome,
                expected_unconsumed,
                KemConsumerContractError::UnacceptedFormOrGrantAdmitted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            )
            .map(|()| advanced_all)
            .map_err(|error| ConsumerShrinkFailure {
                error,
                advanced_all,
            })
        }
        KemContractCaseKind::SingleUseWrapperByteBoundExtreme => {
            check_byte_bound_extremes(member, declaration, &regression).await
        }
        KemContractCaseKind::MalformedProductEncoding => {
            let sampled = sample_pair_at_step(
                arb_malformed_kem_port_input_for_plan(identifier, plan_params),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            let exec_op = input_operation(&sampled.first);
            let expected_unconsumed = extract_expected_unconsumed(sampled.second);
            let check = KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery;
            let outcome =
                invoke_member_direct(member, plan_params, idempotency_key, sampled.first).await;
            assert_refused_with_recovery(
                check,
                exec_op,
                &regression,
                outcome,
                expected_unconsumed,
                KemConsumerContractError::MalformedOrCrossSlotMismatchAdmitted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            )
            .map(|()| advanced_all)
            .map_err(|error| ConsumerShrinkFailure {
                error,
                advanced_all,
            })
        }
        KemContractCaseKind::WrongPublisherSeedMaterialKind => {
            let target_op = match regression.operation {
                KemOperation::Encapsulate => KemOperation::Encapsulate,
                KemOperation::Setup
                | KemOperation::Issue
                | KemOperation::Reissue
                | KemOperation::Decapsulate => KemOperation::Setup,
            };
            let normalized_plan = KemStagePlanParams {
                operation: target_op,
                identity_scope: regression.identity_scope,
                delivery_purpose: None,
            };
            regression.operation = target_op;
            regression.delivery_purpose = None;
            let sampled = sample_strategy_at_step(
                arb_wrong_seed_input_for_plan(identifier, normalized_plan),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            let check = KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery;
            let outcome =
                invoke_member_direct(member, normalized_plan, idempotency_key, sampled.value).await;
            assert_refused_with_recovery(
                check,
                target_op,
                &regression,
                outcome,
                None,
                KemConsumerContractError::MalformedOrCrossSlotMismatchAdmitted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            )
            .map(|()| advanced_all)
            .map_err(|error| ConsumerShrinkFailure {
                error,
                advanced_all,
            })
        }
        KemContractCaseKind::CrossSlotParameterSetDigestMismatch => {
            let (target_op, purpose) = match regression.operation {
                KemOperation::Reissue => (KemOperation::Reissue, Some(DeliveryPurpose::Resale)),
                KemOperation::Decapsulate => (KemOperation::Decapsulate, None),
                KemOperation::Setup | KemOperation::Issue | KemOperation::Encapsulate => {
                    (KemOperation::Issue, Some(DeliveryPurpose::Mint))
                }
            };
            let normalized_plan = KemStagePlanParams {
                operation: target_op,
                identity_scope: regression.identity_scope,
                delivery_purpose: purpose,
            };
            regression.operation = target_op;
            regression.delivery_purpose = purpose;
            let sampled = sample_pair_at_step(
                arb_cross_slot_mismatch_input_for_plan(identifier, normalized_plan),
                regression.sample_seed,
                shrink_step,
            );
            let advanced_all = sampled.advanced_all;
            let expected_unconsumed = extract_expected_unconsumed(sampled.second);
            let check = KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery;
            let outcome =
                invoke_member_direct(member, normalized_plan, idempotency_key, sampled.first).await;
            assert_refused_with_recovery(
                check,
                target_op,
                &regression,
                outcome,
                expected_unconsumed,
                KemConsumerContractError::MalformedOrCrossSlotMismatchAdmitted {
                    check,
                    minimized_regression: Box::new(regression.clone()),
                },
            )
            .map(|()| advanced_all)
            .map_err(|error| ConsumerShrinkFailure {
                error,
                advanced_all,
            })
        }
    }
}

async fn execute_and_shrink_consumer_case(
    member: &KemPortMember,
    declaration: &KemMemberDeclaration,
    case: &KemContractRegressionCase,
) -> ConsumerCaseReturn {
    let mut best_error =
        match execute_single_consumer_case(member, declaration, case, case.shrink_step).await {
            Ok(_) => return Ok(()),
            Err(failure) => failure.error,
        };
    for offset in 1..=MAX_CONSUMER_SHRINK_STEPS {
        let Some(next_step) = case.shrink_step.checked_add(offset) else {
            break;
        };
        match execute_single_consumer_case(member, declaration, case, next_step).await {
            Ok(_) => break,
            Err(shrunk_failure) => {
                best_error = shrunk_failure.error;
                if !shrunk_failure.advanced_all {
                    break;
                }
            }
        }
    }
    Err(best_error)
}

/// Executes the reusable four-slot async `kem-port` consumer contract suite across persisted regressions and all five consumer checks (`CD-08`, `CR-08`).
pub fn run_kem_consumer_contract<'a>(
    deps: &'a KemConsumerContractDeps,
    params: KemConsumerContractParams,
    payload: KemConsumerContractPayload,
) -> KemConsumerContractFuture<'a> {
    Box::pin(async move {
        let identifier = params.declaration.identifier();
        if params.cases_per_check == 0 {
            return Err(KemConsumerContractError::ZeroCasesRequested { identifier });
        }
        let regression_len = u32::try_from(payload.persisted_regressions.len())
            .map_err(|_| KemConsumerContractError::ExecutionCountOverflow { identifier })?;
        let mut planned_total = regression_len;
        for _ in KemConsumerContractCheck::ALL {
            planned_total = planned_total
                .checked_add(params.cases_per_check)
                .ok_or(KemConsumerContractError::ExecutionCountOverflow { identifier })?;
        }
        let _ = planned_total;
        let mut replayed_regressions: u32 = 0;
        let mut executed_cases: u32 = 0;

        for regression in payload.persisted_regressions {
            execute_and_shrink_consumer_case(&deps.member, &params.declaration, &regression)
                .await?;
            replayed_regressions = replayed_regressions
                .checked_add(1)
                .ok_or(KemConsumerContractError::ExecutionCountOverflow { identifier })?;
            executed_cases = executed_cases
                .checked_add(1)
                .ok_or(KemConsumerContractError::ExecutionCountOverflow { identifier })?;
        }

        let supported_scopes = params.declaration.supported_scopes().as_slice();

        for check in KemConsumerContractCheck::ALL {
            for case_idx in 0..params.cases_per_check {
                let sample_seed = params
                    .deterministic_seed
                    .wrapping_add(u64::from(case_idx).wrapping_mul(0x9E37_u64));
                let scope_idx = usize::try_from(case_idx)
                    .unwrap_or(0)
                    .checked_rem(supported_scopes.len())
                    .unwrap_or(0);
                let scope = supported_scopes[scope_idx];
                let candidate = match check {
                    KemConsumerContractCheck::AcceptedFormsAndRelatedTuplesSucceed => {
                        let plan = sample_strategy_at_step(
                            arb_kem_stage_plan_params_for_member(identifier),
                            sample_seed,
                            0,
                        )
                        .value;
                        KemContractRegressionCase {
                            case_kind: KemContractCaseKind::ValidLifecycleAndRelatedTuples,
                            operation: plan.operation,
                            identity_scope: plan.identity_scope,
                            delivery_purpose: plan.delivery_purpose,
                            target_slot: None,
                            sample_seed,
                            shrink_step: 0,
                        }
                    }
                    KemConsumerContractCheck::UnsupportedScopeAndEntitlementGrantRefused => {
                        let plan = sample_strategy_at_step(
                            arb_unaccepted_kem_stage_plan_params_for_member(identifier),
                            sample_seed,
                            0,
                        )
                        .value;
                        KemContractRegressionCase {
                            case_kind: KemContractCaseKind::UnsupportedScopeOrEntitlementGrant,
                            operation: plan.operation,
                            identity_scope: plan.identity_scope,
                            delivery_purpose: plan.delivery_purpose,
                            target_slot: None,
                            sample_seed,
                            shrink_step: 0,
                        }
                    }
                    KemConsumerContractCheck::UnacceptedSlotDescriptorsRefusedWithRecovery => {
                        let plan = sample_strategy_at_step(
                            arb_kem_stage_plan_params_for_member(identifier),
                            sample_seed,
                            0,
                        )
                        .value;
                        KemContractRegressionCase {
                            case_kind: KemContractCaseKind::UnacceptedSlotDescriptor,
                            operation: plan.operation,
                            identity_scope: plan.identity_scope,
                            delivery_purpose: plan.delivery_purpose,
                            target_slot: None,
                            sample_seed,
                            shrink_step: 0,
                        }
                    }
                    KemConsumerContractCheck::DeclaredByteBoundsEnforcedAtAndOutsideExtremes => {
                        let op = if case_idx.checked_rem(2) == Some(1) {
                            KemOperation::Reissue
                        } else {
                            KemOperation::Issue
                        };
                        let purpose = if op == KemOperation::Reissue {
                            Some(DeliveryPurpose::Resale)
                        } else {
                            Some(DeliveryPurpose::Mint)
                        };
                        KemContractRegressionCase {
                            case_kind: KemContractCaseKind::SingleUseWrapperByteBoundExtreme,
                            operation: op,
                            identity_scope: scope,
                            delivery_purpose: purpose,
                            target_slot: None,
                            sample_seed,
                            shrink_step: 0,
                        }
                    }
                    KemConsumerContractCheck::MalformedEncodingsAndCrossSlotMismatchesRefusedWithRecovery => {
                        let kind = match case_idx.checked_rem(3) {
                            Some(1) => KemContractCaseKind::WrongPublisherSeedMaterialKind,
                            Some(2) => KemContractCaseKind::CrossSlotParameterSetDigestMismatch,
                            _ => KemContractCaseKind::MalformedProductEncoding,
                        };
                        let plan = sample_strategy_at_step(
                            arb_kem_stage_plan_params_for_member(identifier),
                            sample_seed,
                            0,
                        )
                        .value;
                        let normalized_scope = if params.declaration.admits_identity_scope(plan.identity_scope) {
                            plan.identity_scope
                        } else {
                            scope
                        };
                        KemContractRegressionCase {
                            case_kind: kind,
                            operation: plan.operation,
                            identity_scope: normalized_scope,
                            delivery_purpose: plan.delivery_purpose,
                            target_slot: None,
                            sample_seed,
                            shrink_step: 0,
                        }
                    }
                };

                execute_and_shrink_consumer_case(&deps.member, &params.declaration, &candidate)
                    .await?;
                executed_cases = executed_cases
                    .checked_add(1)
                    .ok_or(KemConsumerContractError::ExecutionCountOverflow { identifier })?;
            }
        }

        let summary: KemConsumerContractReturn = Ok(KemConsumerContractSuccessReturn {
            identifier,
            replayed_regressions,
            executed_cases,
        });
        summary
    })
}
