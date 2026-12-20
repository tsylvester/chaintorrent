//! Synchronous future waker, fixture builders, invocation wrappers, receipt verification, and seeded `proptest` helpers for [`super::contract_runner`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::credential_forms::{
    IssuanceSecretProductReceiptParams, arb_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, arb_single_use_deployment_id,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentReceiptParams, arb_claim_voucher_product,
    arb_signed_intent_product,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyNamespace, IdempotencyNamespaceOverrides,
    IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind, IdempotencyStoreDeclaration,
    IdempotencyStoreInputForm, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, InputFingerprintRecord, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ProtocolProductCustodySlotParams, RetentionAndLeasePolicy,
    RetentionAndLeasePolicyOverrides, ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_namespace, build_idempotency_store_plan_params,
    build_input_fingerprint_record, build_retention_and_lease_policy,
};
use crate::error::{
    IdempotencyStoreDisposition, IdempotencyStoreRefusalKind, RecoveredSingleUseInputs,
};
use crate::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};

use super::intake_and_tracing::custody_slot_conforms_to_receipt;
use super::interface::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractViolation, PreparePortContractSubjectParams,
    PreparePortContractSubjectPayload, PreparedPortContractSubject,
};
use super::interface_contract::{
    InternalClockAdvanceReturn, InternalPortErrorReturn, InternalPortOutputReturn,
    InternalPortUnitCheckReturn, InternalPreparedSubjectReturn,
};

struct ContractThreadWaker(Thread);

impl Wake for ContractThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

pub(super) fn block_on_contract_future<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(ContractThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(future);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}

pub(super) fn contract_namespace(label: &str) -> IdempotencyNamespace {
    build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some(label.to_owned()),
    })
}

pub(super) fn contract_plan_params(
    declaration: &IdempotencyStoreDeclaration,
    namespace: IdempotencyNamespace,
) -> IdempotencyStorePlanParams {
    let lease_ms = declaration.lease_duration_bounds().min_millis().max(5_000);
    let clamped_lease = lease_ms.min(declaration.lease_duration_bounds().max_millis());
    let retention_ms = declaration
        .retention_bounds()
        .min_millis()
        .max(clamped_lease.saturating_mul(2));
    let clamped_retention = retention_ms
        .min(declaration.retention_bounds().max_millis())
        .max(clamped_lease);
    let timing_policy: RetentionAndLeasePolicy =
        build_retention_and_lease_policy(RetentionAndLeasePolicyOverrides {
            lease_duration_millis: Some(clamped_lease),
            retention_duration_millis: Some(clamped_retention),
        });
    build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides {
        namespace: Some(namespace),
        timing_policy: Some(timing_policy),
        admitted_tables: Some(BTreeSet::from(IdempotencyRecordTableKind::ALL)),
        admitted_operations: Some(BTreeSet::from(IdempotencyStoreOperationKind::ALL)),
    })
}

pub(super) fn contract_stage_key(
    scope_kind: IdempotencyScopeKind,
    seed_byte: u8,
    issued_at_unix_millis: u64,
) -> StageIdempotencyKey {
    let nz = seed_byte.max(1);
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([nz; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some(
            [nz.wrapping_add(17).max(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        ),
        issued_at_unix_millis: Some(issued_at_unix_millis),
    })
}

pub(super) fn contract_default_output_form() -> IdempotencyOutcomeRecordForm {
    let slot = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version:
            boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
        output_slot: slot,
    })
}

pub(super) fn contract_default_fingerprint() -> InputFingerprintRecord {
    build_input_fingerprint_record(Default::default())
}

pub(super) fn prepare_subject(
    deps: &IdempotencyStorePortContractRunnerDeps,
    check: IdempotencyStorePortContractCheck,
    initial_unix_millis: u64,
    confined_namespace: Option<IdempotencyNamespace>,
) -> InternalPreparedSubjectReturn {
    deps.subject_factory
        .prepare_port_contract_subject(
            PreparePortContractSubjectParams {
                initial_unix_millis,
                confined_namespace,
            },
            PreparePortContractSubjectPayload,
        )
        .map_err(
            |source| IdempotencyStorePortContractViolation::SubjectPreparation {
                check,
                source: Box::new(source),
            },
        )
}

pub(super) fn advance_clock(
    subject: &PreparedPortContractSubject,
    check: IdempotencyStorePortContractCheck,
    delta_millis: u64,
) -> InternalClockAdvanceReturn {
    subject
        .clock_driver
        .advance_subject_clock(
            AdvancePortContractClockParams { delta_millis },
            AdvancePortContractClockPayload,
        )
        .map_err(
            |source| IdempotencyStorePortContractViolation::ClockAdvancement {
                check,
                source: Box::new(source),
            },
        )
}

pub(super) fn invoke_port_ok(
    subject: &PreparedPortContractSubject,
    check: IdempotencyStorePortContractCheck,
    plan_params: IdempotencyStorePlanParams,
    payload: IdempotencyStorePayload,
) -> InternalPortOutputReturn {
    let operation_kind = payload.input_form.operation_kind();
    block_on_contract_future(
        subject
            .registered_member
            .port
            .invoke(IdempotencyStorePortParams { plan_params }, payload),
    )
    .map_err(
        |source| IdempotencyStorePortContractViolation::UnexpectedPortError {
            check,
            operation_kind,
            source: Box::new(source),
        },
    )
}

pub(super) fn invoke_via_family_call_ok(
    subject: &PreparedPortContractSubject,
    check: IdempotencyStorePortContractCheck,
    plan_params: IdempotencyStorePlanParams,
    run_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    operation_slots: IdempotencyStoreOperationSlotForms,
    store_payload: IdempotencyStorePayload,
) -> InternalPortOutputReturn {
    let operation_kind = store_payload.input_form.operation_kind();
    let identifier = subject.registered_member.declaration.identifier();
    let mut members = BTreeMap::new();
    members.insert(identifier, subject.registered_member.clone());
    let call_deps = IdempotencyStoreCallDeps { members };
    let call_params = IdempotencyStoreCallParams {
        identifier,
        plan_params,
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key,
            call_started_at_unix_millis,
        },
        operation_slots,
        store_payload,
    };
    block_on_contract_future(call_idempotency_store(
        &call_deps,
        call_params,
        call_payload,
    ))
    .map_err(
        |source| IdempotencyStorePortContractViolation::UnexpectedPortError {
            check,
            operation_kind,
            source: Box::new(source),
        },
    )
}

pub(super) fn invoke_port_expect_refusal(
    subject: &PreparedPortContractSubject,
    check: IdempotencyStorePortContractCheck,
    plan_params: IdempotencyStorePlanParams,
    payload: IdempotencyStorePayload,
    expected_refusal: IdempotencyStoreRefusalKind,
) -> InternalPortErrorReturn {
    let operation_kind = payload.input_form.operation_kind();
    match block_on_contract_future(
        subject
            .registered_member
            .port
            .invoke(IdempotencyStorePortParams { plan_params }, payload),
    ) {
        Ok(_) => Err(
            IdempotencyStorePortContractViolation::ExpectedRefusalMissing {
                check,
                operation_kind,
                expected_refusal,
            },
        ),
        Err(err) => {
            let actual_disposition = err.disposition();
            let actual_refusal = err.refusal_kind();
            if actual_disposition != IdempotencyStoreDisposition::ValueRefusal
                || actual_refusal != Some(expected_refusal)
            {
                return Err(IdempotencyStorePortContractViolation::RefusalMismatch {
                    check,
                    operation_kind,
                    expected_disposition: IdempotencyStoreDisposition::ValueRefusal,
                    actual_disposition,
                    expected_refusal,
                    actual_refusal,
                });
            }
            Ok(err)
        }
    }
}

pub(super) fn verify_recovered_slots_receipts(
    check: IdempotencyStorePortContractCheck,
    operation_kind: IdempotencyStoreOperationKind,
    expected_slots: usize,
    recovered: &[SingleUseCustodySlot],
) -> InternalPortUnitCheckReturn {
    if recovered.len() != expected_slots {
        return Err(
            IdempotencyStorePortContractViolation::SingleUseMoveRecoveryMismatch {
                check,
                operation_kind,
                expected_slots,
                actual_slots: recovered.len(),
            },
        );
    }
    for slot in recovered {
        if !custody_slot_conforms_to_receipt(slot, slot.slot_form()) {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: slot.slot_form(),
                },
            );
        }
    }
    Ok(())
}

pub(super) fn verify_recovered_bundle_receipts(
    check: IdempotencyStorePortContractCheck,
    operation_kind: IdempotencyStoreOperationKind,
    expected_slots: usize,
    bundle: &RecoveredSingleUseInputs,
) -> InternalPortUnitCheckReturn {
    let actual_slots = bundle.total_slot_count();
    if actual_slots != expected_slots {
        return Err(
            IdempotencyStorePortContractViolation::SingleUseMoveRecoveryMismatch {
                check,
                operation_kind,
                expected_slots,
                actual_slots,
            },
        );
    }
    for slot in &bundle.raw_wrappers {
        if slot
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: slot.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: crate::declaration::SingleUseCustodySlotForm::RawWrapper(
                        slot.slot_form,
                    ),
                },
            );
        }
    }
    for slot in &bundle.deployment_allocations {
        if slot
            .product
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: slot.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: crate::declaration::SingleUseCustodySlotForm::DeploymentAllocation(
                        slot.slot_form,
                    ),
                },
            );
        }
    }
    for slot in &bundle.issuance_secrets {
        if slot
            .product
            .decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: slot.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: crate::declaration::SingleUseCustodySlotForm::IssuanceSecret(
                        slot.slot_form,
                    ),
                },
            );
        }
    }
    for slot in &bundle.signed_intents {
        if slot
            .product
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: slot.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: crate::declaration::SingleUseCustodySlotForm::SignedIntent(
                        slot.slot_form,
                    ),
                },
            );
        }
    }
    for slot in &bundle.claim_vouchers {
        if slot
            .product
            .decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: slot.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStorePortContractViolation::ReceiptConformanceFailure {
                    check,
                    slot_form: crate::declaration::SingleUseCustodySlotForm::ClaimVoucher(
                        slot.slot_form,
                    ),
                },
            );
        }
    }
    Ok(())
}

pub(super) fn sample_seeded_custody_slot(
    runner: &mut TestRunner,
    variant_index: usize,
    slot_index: u16,
) -> SingleUseCustodySlot {
    match variant_index.rem_euclid(4) {
        0 => {
            let strat = arb_single_use_deployment_id();
            let product = match strat.new_tree(runner) {
                Ok(tree) => tree.current(),
                Err(_) => protocol_products::deployment_identity::build_single_use_deployment_id(
                    Default::default(),
                ),
            };
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index,
                product: CustodyEligibleProtocolProduct::DeploymentAllocation(product),
            })
        }
        1 => {
            let strat = arb_issuance_secret_product();
            let product = match strat.new_tree(runner) {
                Ok(tree) => tree.current(),
                Err(_) => protocol_products::credential_forms::build_issuance_secret_product(
                    Default::default(),
                ),
            };
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index,
                product: CustodyEligibleProtocolProduct::IssuanceSecret(product),
            })
        }
        2 => {
            let strat = arb_signed_intent_product();
            let product = match strat.new_tree(runner) {
                Ok(tree) => tree.current(),
                Err(_) => protocol_products::intent_and_voucher_forms::build_signed_intent_product(
                    Default::default(),
                ),
            };
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index,
                product: CustodyEligibleProtocolProduct::SignedIntent(product),
            })
        }
        _ => {
            let strat = arb_claim_voucher_product();
            let product = match strat.new_tree(runner) {
                Ok(tree) => tree.current(),
                Err(_) => protocol_products::intent_and_voucher_forms::build_claim_voucher_product(
                    Default::default(),
                ),
            };
            SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
                slot_index,
                product: CustodyEligibleProtocolProduct::ClaimVoucher(product),
            })
        }
    }
}

pub(super) fn make_acquire_payload(
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprintRecord,
    single_use_custody_inputs: Vec<SingleUseCustodySlot>,
    deduplication_identity: Option<ServiceDeduplicationIdentity>,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> IdempotencyStorePayload {
    let input_form = IdempotencyStoreInputForm::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: input_fingerprint.slot_forms(),
        custody_slots: single_use_custody_inputs
            .iter()
            .map(SingleUseCustodySlot::slot_form)
            .collect(),
        deduplication_form: deduplication_identity
            .as_ref()
            .map(ServiceDeduplicationIdentity::form_descriptor),
        expected_outcome_form: expected_outcome_form.clone(),
    };
    IdempotencyStorePayload {
        input_form,
        input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint,
            single_use_custody_inputs,
            deduplication_identity,
            expected_outcome_form,
        })),
    }
}

pub(super) fn make_seeded_runner(seed: [u8; 32]) -> TestRunner {
    TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    )
}
