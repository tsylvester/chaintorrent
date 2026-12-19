//! Reusable `test-support` consumer contract test runner [`run_idempotency_store_consumer_contract`] for [`super`].

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::credential_forms::{
    IdentityScope, IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_deployment_id, build_entitlement_id, build_interval_index, build_principal_id,
    build_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimVoucherConstructorParamsOverrides,
    ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, ValidatedCaip2ChainIdParams, build_claim_voucher_product,
    build_intent_nonce, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespaceOverrides, IdempotencyStorePlanParams,
    InitialSagaRunProgressParams, MultiUseOutputCustodyMode, NamespacedSagaRunKeyOverrides,
    OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams, SagaEscalationState,
    SagaRunProgressRecord, ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    ValidSagaLifecycleAndEscalation, ValidatedDeduplicationIdentityParams,
    ValidatedDeduplicationProduct, build_idempotency_namespace, build_namespaced_saga_run_key,
};
use crate::error::IdempotencyStoreDisposition;
use crate::port::{
    AcquireStageLeaseRequest, CheckpointSagaRunRequest, IdempotencyStoreInput,
    IdempotencyStorePayload, IdempotencyStorePortParams, SagaCheckpointTransition,
};

use super::call_idempotency_store;
use super::interface::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreContractKind, IdempotencyStoreContractReport,
    IdempotencyStoreContractRunnerDeps, IdempotencyStoreContractRunnerParams,
    IdempotencyStoreContractRunnerPayload, IdempotencyStoreContractRunnerReturn,
    IdempotencyStoreContractViolation, IdempotencyStoreRegisteredMember,
    RunIdempotencyStoreContractFn,
};
use super::interface_contract::{InternalContractCaseCountReturn, InternalContractCheckReturn};
use super::mock_consumer_bounds::run_unaccepted_descriptors_and_bound_edges;
use super::mock_consumer_malformed::run_malformed_and_protocol_refusal_cases;
use super::mock_contract_types::{
    block_on_future, prepare_fresh_member, verify_recovered_custody_slot_receipt,
};
use super::mock_producer_contract::{
    execution_context_for_seed, plan_params_for_member, single_slot_fingerprint, stage_key_for_seed,
};

pub(super) fn valid_recovery_probe_slot() -> SingleUseCustodySlot {
    SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 0_u16,
        product: CustodyEligibleProtocolProduct::DeploymentAllocation(
            build_single_use_deployment_id(Default::default()),
        ),
    })
}

pub(super) fn expect_value_refusal_with_valid_recovery(
    call_deps: &IdempotencyStoreCallDeps,
    call_params: IdempotencyStoreCallParams,
    call_payload: IdempotencyStoreCallPayload,
    expected_slots: usize,
) -> InternalContractCheckReturn {
    let operation_kind = call_payload.store_payload.input_form.operation_kind();
    match block_on_future(call_idempotency_store(call_deps, call_params, call_payload)) {
        Ok(_) => Err(
            IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                contract_kind: IdempotencyStoreContractKind::Consumer,
                operation_kind,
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
            if recovered.len() != expected_slots {
                return Err(
                    IdempotencyStoreContractViolation::SingleUseRecoveryConformance {
                        operation_kind,
                        expected_slots,
                        actual_slots: recovered.len(),
                    },
                );
            }
            for slot in &recovered {
                verify_recovered_custody_slot_receipt(operation_kind, slot)?;
            }
            Ok(())
        }
    }
}

pub(super) fn expect_port_value_refusal_with_valid_recovery(
    member: &IdempotencyStoreRegisteredMember,
    plan_params: IdempotencyStorePlanParams,
    store_payload: IdempotencyStorePayload,
    expected_slots: usize,
) -> InternalContractCheckReturn {
    let operation_kind = store_payload.input_form.operation_kind();
    match block_on_future(
        member
            .port
            .invoke(IdempotencyStorePortParams { plan_params }, store_payload),
    ) {
        Ok(_) => Err(
            IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                contract_kind: IdempotencyStoreContractKind::Consumer,
                operation_kind,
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
            if recovered.len() != expected_slots {
                return Err(
                    IdempotencyStoreContractViolation::SingleUseRecoveryConformance {
                        operation_kind,
                        expected_slots,
                        actual_slots: recovered.len(),
                    },
                );
            }
            for slot in &recovered {
                verify_recovered_custody_slot_receipt(operation_kind, slot)?;
            }
            Ok(())
        }
    }
}

pub(super) fn default_outcome_form() -> crate::declaration::IdempotencyOutcomeRecordForm {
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

pub(super) fn expect_call_ok(
    member: &IdempotencyStoreRegisteredMember,
    plan_params: &IdempotencyStorePlanParams,
    exec_ctx: IdempotencyCallExecutionContext,
    operation_slots: IdempotencyStoreOperationSlotForms,
    input: IdempotencyStoreInput,
) -> InternalContractCheckReturn {
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let call_params = IdempotencyStoreCallParams {
        identifier: member.declaration.identifier(),
        plan_params: plan_params.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: exec_ctx,
        operation_slots,
        store_payload: IdempotencyStorePayload { input_form, input },
    };
    block_on_future(call_idempotency_store(
        &call_deps,
        call_params,
        call_payload,
    ))
    .map(|_| ())
    .map_err(
        |err| IdempotencyStoreContractViolation::IdempotencyStoreCall {
            contract_kind: IdempotencyStoreContractKind::Consumer,
            source: Box::new(err),
        },
    )
}

fn run_accepted_multi_input_combinations(
    deps: &IdempotencyStoreContractRunnerDeps,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.consumer.accepted".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let outcome_form = default_outcome_form();
    let nonzero_one = NonZeroU64::new(1_u64).unwrap_or(NonZeroU64::MIN);
    let mut cases: u32 = 0;

    let base_chain = Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::Eip155,
        chain_id: nonzero_one,
    });
    let base_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: None,
    });
    let base_dedup = ServiceDeduplicationIdentity::ChainIntent {
        chain_id: base_chain,
        acting_principal: base_principal,
        action_kind: IntentActionKind::Lock,
        intent_nonce: build_intent_nonce(Default::default()),
    };
    let base_intent =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0_u16,
            product: CustodyEligibleProtocolProduct::SignedIntent(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    form_descriptor: Some(SignedIntentFormDescriptor::EvmEip712),
                    view: None,
                },
            )),
        });
    let fp1 = single_slot_fingerprint(11_u8);
    expect_call_ok(
        &member,
        &plan_params,
        execution_context_for_seed(11_u8),
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp1.slot_forms(),
            custody_slots: vec![base_intent.slot_form()],
            deduplication_form: Some(base_dedup.form_descriptor()),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(11_u8),
            input_fingerprint: fp1,
            single_use_custody_inputs: vec![base_intent],
            deduplication_identity: Some(base_dedup),
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    cases = cases.saturating_add(1);

    let pq_chain = Caip2ChainId::from_validated(ValidatedCaip2ChainIdParams {
        namespace: Caip2ChainNamespace::ChainPq,
        chain_id: nonzero_one,
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let pq_dedup = ServiceDeduplicationIdentity::ChainIntent {
        chain_id: pq_chain,
        acting_principal: pq_principal.clone(),
        action_kind: IntentActionKind::Lock,
        intent_nonce: build_intent_nonce(Default::default()),
    };
    let pq_voucher =
        SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
            slot_index: 0_u16,
            product: CustodyEligibleProtocolProduct::ClaimVoucher(build_claim_voucher_product(
                ClaimVoucherConstructorParamsOverrides {
                    form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                    view: None,
                },
            )),
        });
    let fp2 = single_slot_fingerprint(12_u8);
    expect_call_ok(
        &member,
        &plan_params,
        execution_context_for_seed(12_u8),
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp2.slot_forms(),
            custody_slots: vec![pq_voucher.slot_form()],
            deduplication_form: Some(pq_dedup.form_descriptor()),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(12_u8),
            input_fingerprint: fp2,
            single_use_custody_inputs: vec![pq_voucher],
            deduplication_identity: Some(pq_dedup),
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    cases = cases.saturating_add(1);

    for (idx, (scope, iss_form)) in [
        (
            IdentityScope::Asset,
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
        (
            IdentityScope::Entitlement,
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let seed_byte = u8::try_from(idx.saturating_add(14)).unwrap_or(14_u8);
        let fp = single_slot_fingerprint(seed_byte);
        let iss_slot =
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index: 0_u16,
                product: CustodyEligibleProtocolProduct::IssuanceSecret(
                    build_issuance_secret_product(
                        IssuanceSecretProductConstructorParamsOverrides {
                            form_descriptor: Some(iss_form),
                            view: None,
                        },
                    ),
                ),
            });
        expect_call_ok(
            &member,
            &plan_params,
            execution_context_for_seed(seed_byte),
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.slot_forms(),
                custody_slots: vec![iss_slot.slot_form()],
                deduplication_form: None,
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: Some(scope),
                expected_artifact_commitment_scheme: None,
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key_for_seed(seed_byte),
                input_fingerprint: fp,
                single_use_custody_inputs: vec![iss_slot],
                deduplication_identity: None,
                expected_outcome_form: outcome_form.clone(),
            })),
        )?;
        cases = cases.saturating_add(1);
    }

    for (idx, scheme) in CommitmentSchemeId::ALL.into_iter().enumerate() {
        let seed_byte = u8::try_from(idx.saturating_add(18)).unwrap_or(18_u8);
        let fp = single_slot_fingerprint(seed_byte);
        let merkle_dedup = ServiceDeduplicationIdentity::from_validated_product(
            ValidatedDeduplicationIdentityParams {
                product: ValidatedDeduplicationProduct::MerkleArtifact {
                    artifact_root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                        scheme_id: Some(scheme),
                        bytes: None,
                    }),
                },
            },
        );
        expect_call_ok(
            &member,
            &plan_params,
            execution_context_for_seed(seed_byte),
            IdempotencyStoreOperationSlotForms::AcquireStageLease {
                scope_kind: IdempotencyScopeKind::StageExecution,
                fingerprint_slots: fp.slot_forms(),
                custody_slots: Vec::new(),
                deduplication_form: Some(merkle_dedup.form_descriptor()),
                expected_outcome_form: outcome_form.clone(),
                expected_issuance_scope: None,
                expected_artifact_commitment_scheme: Some(scheme),
                expected_replay_keying_mode: None,
                required_minimum_settlement_tier: None,
            },
            IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key: stage_key_for_seed(seed_byte),
                input_fingerprint: fp,
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: Some(merkle_dedup),
                expected_outcome_form: outcome_form.clone(),
            })),
        )?;
        cases = cases.saturating_add(1);
    }

    let rot_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::MlDsa87KeyRotation {
                acting_principal: pq_principal,
                pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                rotation_counter: nonzero_one,
            },
        },
    );
    let fp_rot = single_slot_fingerprint(22_u8);
    expect_call_ok(
        &member,
        &plan_params,
        execution_context_for_seed(22_u8),
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_rot.slot_forms(),
            custody_slots: Vec::new(),
            deduplication_form: Some(rot_dedup.form_descriptor()),
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
            required_minimum_settlement_tier: None,
        },
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(22_u8),
            input_fingerprint: fp_rot,
            single_use_custody_inputs: Vec::new(),
            deduplication_identity: Some(rot_dedup),
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    cases = cases.saturating_add(1);

    let reg_dedup = ServiceDeduplicationIdentity::from_validated_product(
        ValidatedDeduplicationIdentityParams {
            product: ValidatedDeduplicationProduct::RegistryDeployment {
                deployment_id: build_deployment_id(Default::default()),
                entitlement_id: Some(build_entitlement_id(Default::default())),
                interval_index: Some(build_interval_index(Default::default())),
                minimum_tier: SettlementTierIdentifier::Hard,
            },
        },
    );
    let fp_reg = single_slot_fingerprint(24_u8);
    expect_call_ok(
        &member,
        &plan_params,
        execution_context_for_seed(24_u8),
        IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: IdempotencyScopeKind::StageExecution,
            fingerprint_slots: fp_reg.slot_forms(),
            custody_slots: Vec::new(),
            deduplication_form: Some(reg_dedup.form_descriptor()),
            expected_outcome_form: outcome_form,
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: Some(SettlementTierIdentifier::Soft),
        },
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key: stage_key_for_seed(24_u8),
            input_fingerprint: fp_reg,
            single_use_custody_inputs: Vec::new(),
            deduplication_identity: Some(reg_dedup),
            expected_outcome_form: default_outcome_form(),
        })),
    )?;
    cases = cases.saturating_add(1);

    let exec_saga = execution_context_for_seed(26_u8);
    let initial_saga = SagaRunProgressRecord::from_initial_run(InitialSagaRunProgressParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        run_key: build_namespaced_saga_run_key(NamespacedSagaRunKeyOverrides {
            namespace: Some(namespace),
            run_key: Some(exec_saga.run_key),
        }),
        fencing_token: FencingToken::initial(),
        lifecycle_and_escalation: ValidSagaLifecycleAndEscalation::ExecutingForward {
            escalation_state: SagaEscalationState::Clear,
        },
    });
    expect_call_ok(
        &member,
        &plan_params,
        exec_saga,
        IdempotencyStoreOperationSlotForms::CheckpointSagaRun {
            scope_kind: IdempotencyScopeKind::SagaRun,
            record_version: SettlementOutcomeRecordVersion::V1,
            compensable_stage_count: 0_u16,
        },
        IdempotencyStoreInput::CheckpointSagaRun(Box::new(CheckpointSagaRunRequest {
            transition: SagaCheckpointTransition::InitialGrant(Box::new(initial_saga)),
        })),
    )?;
    Ok(cases.saturating_add(1))
}

/// Executes the reusable `idempotency-store-port` consumer contract suite across deterministic regressions, bound edges, and seeded malformed-encoding samples.
pub fn run_idempotency_store_consumer_contract(
    deps: &IdempotencyStoreContractRunnerDeps,
    params: IdempotencyStoreContractRunnerParams,
    _payload: IdempotencyStoreContractRunnerPayload,
) -> IdempotencyStoreContractRunnerReturn {
    if params.generated_cases_per_operation == 0 {
        return Err(IdempotencyStoreContractViolation::ZeroGeneratedCasesConfigured);
    }
    let probe_member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let member_identifier = probe_member.declaration.identifier();
    let mut verified_case_count: u32 = 0;

    verified_case_count =
        verified_case_count.saturating_add(run_accepted_multi_input_combinations(deps)?);
    verified_case_count =
        verified_case_count.saturating_add(run_unaccepted_descriptors_and_bound_edges(deps)?);
    verified_case_count =
        verified_case_count.saturating_add(run_malformed_and_protocol_refusal_cases(deps, params)?);

    Ok(IdempotencyStoreContractReport {
        contract_kind: IdempotencyStoreContractKind::Consumer,
        member_identifier,
        verified_case_count,
    })
}

const _: RunIdempotencyStoreContractFn = run_idempotency_store_consumer_contract;
