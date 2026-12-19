//! Malformed product-encoding consumer contract checks across [`super::call_idempotency_store`] and [`crate::port::IIdempotencyStorePort::invoke`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, arb_malformed_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, arb_malformed_deployment_id,
    arb_malformed_entitlement_id, arb_malformed_interval_index, arb_malformed_principal_id,
    arb_malformed_single_use_deployment_id, build_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind,
    SignedIntentFormDescriptor, ValidatedCaip2ChainIdParams, arb_malformed_claim_voucher_product,
    arb_malformed_signed_intent_product, build_intent_nonce,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespaceOverrides, IdempotencyStoreOperationKind,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams,
    ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_idempotency_namespace,
};
use crate::error::IdempotencyStoreDisposition;
use crate::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};

use super::call_idempotency_store;
use super::interface::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreContractKind, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractRunnerParams, IdempotencyStoreContractViolation,
};
use super::interface_contract::{InternalBoxedStrategy, InternalContractCaseCountReturn};
use super::mock_consumer_contract::{
    expect_port_value_refusal_with_valid_recovery, expect_value_refusal_with_valid_recovery,
    valid_recovery_probe_slot,
};
use super::mock_consumer_protocol::run_key_mismatch_and_replay_failure_checks;
use super::mock_contract_types::{block_on_future, prepare_fresh_member};
use super::mock_producer_contract::{
    execution_context_for_seed, plan_params_for_member, single_slot_fingerprint, stage_key_for_seed,
};

fn default_multi_use_outcome_form() -> crate::declaration::IdempotencyOutcomeRecordForm {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    crate::declaration::IdempotencyOutcomeRecordForm::from_single_output_slot(
        SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        },
    )
}

fn verify_malformed_slot_recovery_on_both(
    deps: &IdempotencyStoreContractRunnerDeps,
    call_slot: SingleUseCustodySlot,
    expected_call_slot: SingleUseCustodySlot,
    port_slot: SingleUseCustodySlot,
    expected_port_slot: SingleUseCustodySlot,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.consumer.malformed".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace);
    let exec_ctx = execution_context_for_seed(seed_byte);
    let stage_key = stage_key_for_seed(seed_byte);
    let fingerprint = single_slot_fingerprint(seed_byte);
    let outcome_form = default_multi_use_outcome_form();
    let slot_form = call_slot.slot_form();

    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint.slot_forms(),
        custody_slots: vec![slot_form],
        deduplication_form: None,
        expected_outcome_form: outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let call_res = block_on_future(call_idempotency_store(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form: input_form.clone(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint.clone(),
                        single_use_custody_inputs: vec![call_slot],
                        deduplication_identity: None,
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
    ));
    match call_res {
        Ok(_) => {
            return Err(
                IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                },
            );
        }
        Err(err) => {
            if err.disposition() != IdempotencyStoreDisposition::ValueRefusal {
                return Err(IdempotencyStoreContractViolation::IdempotencyStoreCall {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    source: Box::new(err),
                });
            }
            let recovered = err.into_unconsumed_single_use_slots();
            if recovered != vec![expected_call_slot] {
                return Err(
                    IdempotencyStoreContractViolation::SingleUseRecoveryConformance {
                        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        expected_slots: 1,
                        actual_slots: recovered.len(),
                    },
                );
            }
        }
    }

    let port_res = block_on_future(member.port.invoke(
        IdempotencyStorePortParams { plan_params },
        IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fingerprint,
                single_use_custody_inputs: vec![port_slot],
                deduplication_identity: None,
                expected_outcome_form: outcome_form,
            })),
        },
    ));
    match port_res {
        Ok(_) => Err(
            IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                contract_kind: IdempotencyStoreContractKind::Consumer,
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            },
        ),
        Err(err) => {
            if err.disposition() != IdempotencyStoreDisposition::ValueRefusal {
                return Err(IdempotencyStoreContractViolation::IdempotencyStoreCall {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    source: Box::new(err),
                });
            }
            let recovered = err.into_unconsumed_single_use_slots();
            if recovered != vec![expected_port_slot] {
                return Err(
                    IdempotencyStoreContractViolation::SingleUseRecoveryConformance {
                        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        expected_slots: 1,
                        actual_slots: recovered.len(),
                    },
                );
            }
            Ok(2_u32)
        }
    }
}

fn verify_malformed_dedup_recovery_on_both(
    deps: &IdempotencyStoreContractRunnerDeps,
    dedup: ServiceDeduplicationIdentity,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.consumer.dedup".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace);
    let exec_ctx = execution_context_for_seed(seed_byte);
    let stage_key = stage_key_for_seed(seed_byte);
    let fingerprint = single_slot_fingerprint(seed_byte);
    let outcome_form = default_multi_use_outcome_form();
    let probe_call_slot = valid_recovery_probe_slot();
    let probe_port_slot = valid_recovery_probe_slot();

    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint.slot_forms(),
        custody_slots: vec![probe_call_slot.slot_form()],
        deduplication_form: Some(dedup.form_descriptor()),
        expected_outcome_form: outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: exec_ctx,
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form: input_form.clone(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint.clone(),
                        single_use_custody_inputs: vec![probe_call_slot],
                        deduplication_identity: Some(dedup.clone()),
                        expected_outcome_form: outcome_form.clone(),
                    },
                )),
            },
        },
        1,
    )?;
    expect_port_value_refusal_with_valid_recovery(
        &member,
        plan_params,
        IdempotencyStorePayload {
            input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fingerprint,
                single_use_custody_inputs: vec![probe_port_slot],
                deduplication_identity: Some(dedup),
                expected_outcome_form: outcome_form,
            })),
        },
        1,
    )?;
    Ok(2_u32)
}

fn sample_and_verify_malformed_custody_product<T: std::fmt::Debug>(
    deps: &IdempotencyStoreContractRunnerDeps,
    runner: &mut TestRunner,
    strategy: &InternalBoxedStrategy<T>,
    into_eligible: fn(T) -> CustodyEligibleProtocolProduct,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let mut twin_a = runner.clone();
    let mut twin_b = runner.clone();
    let mut twin_c = runner.clone();
    if let (Ok(t1), Ok(t2), Ok(t3), Ok(t4)) = (
        strategy.new_tree(runner),
        strategy.new_tree(&mut twin_a),
        strategy.new_tree(&mut twin_b),
        strategy.new_tree(&mut twin_c),
    ) {
        let wrap = |item: T| {
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index: 0_u16,
                product: into_eligible(item),
            })
        };
        verify_malformed_slot_recovery_on_both(
            deps,
            wrap(t1.current()),
            wrap(t2.current()),
            wrap(t3.current()),
            wrap(t4.current()),
            seed_byte,
        )
    } else {
        Ok(0_u32)
    }
}

pub(super) fn run_malformed_and_protocol_refusal_cases(
    deps: &IdempotencyStoreContractRunnerDeps,
    params: IdempotencyStoreContractRunnerParams,
) -> InternalContractCaseCountReturn {
    let mut verified: u32 = run_key_mismatch_and_replay_failure_checks(deps)?;
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed),
    );
    let mal_su_dep =
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64)
            .boxed();
    let mal_iss = arb_malformed_issuance_secret_product(
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
    )
    .boxed();
    let mal_intent =
        arb_malformed_signed_intent_product(SignedIntentFormDescriptor::EvmEip712).boxed();
    let mal_voucher =
        arb_malformed_claim_voucher_product(ClaimVoucherFormDescriptor::BaseDualSigned).boxed();
    let mal_principal = arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20).boxed();
    let mal_dep = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64).boxed();
    let mal_ent = arb_malformed_entitlement_id(EntitlementIdFormDescriptor::EvmUint256).boxed();
    let mal_iv =
        arb_malformed_interval_index(IntervalIndexFormDescriptor::PostGenesisPositive).boxed();

    let nonzero_one = std::num::NonZeroU64::new(1_u64).unwrap_or(std::num::NonZeroU64::MIN);
    let base_chain = Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: nonzero_one,
    });

    for idx in 0..params.generated_cases_per_operation {
        let seed_offset = idx.checked_rem(120_u16).unwrap_or(0_u16);
        let seed_byte = u8::try_from(seed_offset.saturating_add(90)).unwrap_or(90_u8);

        verified = verified.saturating_add(sample_and_verify_malformed_custody_product(
            deps,
            &mut runner,
            &mal_su_dep,
            CustodyEligibleProtocolProduct::DeploymentAllocation,
            seed_byte,
        )?);
        verified = verified.saturating_add(sample_and_verify_malformed_custody_product(
            deps,
            &mut runner,
            &mal_iss,
            CustodyEligibleProtocolProduct::IssuanceSecret,
            seed_byte.saturating_add(1),
        )?);
        verified = verified.saturating_add(sample_and_verify_malformed_custody_product(
            deps,
            &mut runner,
            &mal_intent,
            CustodyEligibleProtocolProduct::SignedIntent,
            seed_byte.saturating_add(2),
        )?);
        verified = verified.saturating_add(sample_and_verify_malformed_custody_product(
            deps,
            &mut runner,
            &mal_voucher,
            CustodyEligibleProtocolProduct::ClaimVoucher,
            seed_byte.saturating_add(3),
        )?);

        if let Ok(tree) = mal_principal.new_tree(&mut runner) {
            let dedup = ServiceDeduplicationIdentity::ChainIntent {
                chain_id: base_chain.clone(),
                acting_principal: tree.current(),
                action_kind: IntentActionKind::Lock,
                intent_nonce: build_intent_nonce(Default::default()),
            };
            let added =
                verify_malformed_dedup_recovery_on_both(deps, dedup, seed_byte.saturating_add(4))?;
            verified = verified.saturating_add(added);
        }

        if let Ok(tree) = mal_dep.new_tree(&mut runner) {
            let dedup = ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::RegistryDeployment {
                        deployment_id: tree.current(),
                        entitlement_id: None,
                        interval_index: None,
                        minimum_tier: SettlementTierIdentifier::Hard,
                    },
                },
            );
            let added =
                verify_malformed_dedup_recovery_on_both(deps, dedup, seed_byte.saturating_add(5))?;
            verified = verified.saturating_add(added);
        }

        if let Ok(tree) = mal_ent.new_tree(&mut runner) {
            let dedup = ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::RegistryDeployment {
                        deployment_id: build_deployment_id(Default::default()),
                        entitlement_id: Some(tree.current()),
                        interval_index: None,
                        minimum_tier: SettlementTierIdentifier::Hard,
                    },
                },
            );
            let added =
                verify_malformed_dedup_recovery_on_both(deps, dedup, seed_byte.saturating_add(6))?;
            verified = verified.saturating_add(added);
        }

        if let Ok(tree) = mal_iv.new_tree(&mut runner) {
            let dedup = ServiceDeduplicationIdentity::from_validated_product(
                ValidatedDeduplicationIdentityParams {
                    product: ValidatedDeduplicationProduct::RegistryDeployment {
                        deployment_id: build_deployment_id(Default::default()),
                        entitlement_id: None,
                        interval_index: Some(tree.current()),
                        minimum_tier: SettlementTierIdentifier::Hard,
                    },
                },
            );
            let added =
                verify_malformed_dedup_recovery_on_both(deps, dedup, seed_byte.saturating_add(7))?;
            verified = verified.saturating_add(added);
        }
    }
    Ok(verified)
}
