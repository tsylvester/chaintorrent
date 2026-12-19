//! Closed contract-runner identifier methods, secret-free violation formatting, builders, function mocks, safe synchronous future driver, and shared conformance helpers for [`super`].

use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use protocol_products::credential_forms::IssuanceSecretProductReceiptParams;
use protocol_products::deployment_identity::DeploymentIdReceiptParams;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentReceiptParams,
};

use crate::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, SingleUseCustodySlot,
    SingleUseCustodySlotForm, SingleUseCustodyValue,
};
use crate::error::RecoveredSingleUseInputs;

use super::interface::{
    IdempotencyStoreContractKind, IdempotencyStoreContractReport,
    IdempotencyStoreContractRunnerDeps, IdempotencyStoreContractRunnerParams,
    IdempotencyStoreContractRunnerPayload, IdempotencyStoreContractRunnerReturn,
    IdempotencyStoreContractViolation, IdempotencyStoreOutputConformanceCheck,
    PrepareRegisteredMemberParams, PrepareRegisteredMemberPayload, RunIdempotencyStoreContractFn,
    SharedIdempotencyStoreContractSubjectFactory,
};
use super::interface_contract::{InternalContractCheckReturn, InternalSubjectMemberReturn};

pub(super) use super::mock_conformance_checks::verify_emitted_output_conformance;

const DEFAULT_CONTRACT_SEED: [u8; 32] = [0x5A_u8; 32];
const DEFAULT_GENERATED_CASES_PER_OPERATION: u16 = 4_u16;
const DEFAULT_REPORT_VERIFIED_CASES: u32 = 32_u32;

impl IdempotencyStoreContractKind {
    /// Complete closed member set in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 2] = [Self::Producer, Self::Consumer];

    /// Total canonical lowercase snake-case spelling for this contract suite identifier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Producer => "producer",
            Self::Consumer => "consumer",
        }
    }
}

impl IdempotencyStoreOutputConformanceCheck {
    /// Complete closed member set in strictly ascending declaration and `Ord` order.
    pub const ALL: [Self; 7] = [
        Self::VariantMatchesOperation,
        Self::OutputFormMatchesAccepted,
        Self::StageKeyAndFencingTokenConsistent,
        Self::AscendingSlotConfirmationsAndStatuses,
        Self::SagaCheckpointProgressConsistent,
        Self::ScanOrderingCursorAndBatchBounds,
        Self::PurgeCountsWithinBatchCeiling,
    ];

    /// Total canonical lowercase snake-case spelling for this output conformance check.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::VariantMatchesOperation => "variant_matches_operation",
            Self::OutputFormMatchesAccepted => "output_form_matches_accepted",
            Self::StageKeyAndFencingTokenConsistent => "stage_key_and_fencing_token_consistent",
            Self::AscendingSlotConfirmationsAndStatuses => {
                "ascending_slot_confirmations_and_statuses"
            }
            Self::SagaCheckpointProgressConsistent => "saga_checkpoint_progress_consistent",
            Self::ScanOrderingCursorAndBatchBounds => "scan_ordering_cursor_and_batch_bounds",
            Self::PurgeCountsWithinBatchCeiling => "purge_counts_within_batch_ceiling",
        }
    }
}

impl Debug for IdempotencyStoreContractRunnerDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdempotencyStoreContractRunnerDeps")
            .field(
                "subject_factory",
                &"SharedIdempotencyStoreContractSubjectFactory",
            )
            .finish()
    }
}

impl Display for IdempotencyStoreContractViolation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroGeneratedCasesConfigured => f.write_str(
                "idempotency store contract runner requires generated_cases_per_operation >= 1",
            ),
            Self::SubjectPreparation {
                contract_kind,
                source,
            } => write!(
                f,
                "idempotency store {} contract subject preparation failed: {}",
                contract_kind.name(),
                source
            ),
            Self::IdempotencyStoreCall {
                contract_kind,
                source,
            } => write!(
                f,
                "idempotency store {} contract call failed: {}",
                contract_kind.name(),
                source
            ),
            Self::ExpectedValueRefusalMissing {
                contract_kind,
                operation_kind,
            } => write!(
                f,
                "idempotency store {} contract expected ValueRefusal on {}",
                contract_kind.name(),
                operation_kind.name()
            ),
            Self::EmittedOutputConformance {
                operation_kind,
                check,
            } => write!(
                f,
                "idempotency store producer contract output failed {} on {}",
                check.name(),
                operation_kind.name()
            ),
            Self::SingleUseRecoveryConformance {
                operation_kind,
                expected_slots,
                actual_slots,
            } => write!(
                f,
                "idempotency store single-use recovery count mismatch on {} (expected {}, actual {})",
                operation_kind.name(),
                expected_slots,
                actual_slots
            ),
            Self::ReceiptDecoderConformance {
                operation_kind,
                slot_form,
            } => write!(
                f,
                "idempotency store single-use receipt decoder failed on {} for {:?}",
                operation_kind.name(),
                slot_form
            ),
        }
    }
}

impl std::error::Error for IdempotencyStoreContractViolation {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SubjectPreparation { source, .. } | Self::IdempotencyStoreCall { source, .. } => {
                Some(source.as_ref())
            }
            Self::ZeroGeneratedCasesConfigured
            | Self::ExpectedValueRefusalMissing { .. }
            | Self::EmittedOutputConformance { .. }
            | Self::SingleUseRecoveryConformance { .. }
            | Self::ReceiptDecoderConformance { .. } => None,
        }
    }
}

/// Optional field overrides for [`build_prepare_registered_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareRegisteredMemberParamsOverrides;

/// Builds a valid [`PrepareRegisteredMemberParams`].
#[must_use]
pub const fn build_prepare_registered_member_params(
    _overrides: PrepareRegisteredMemberParamsOverrides,
) -> PrepareRegisteredMemberParams {
    PrepareRegisteredMemberParams
}

/// Optional field overrides for [`build_prepare_registered_member_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrepareRegisteredMemberPayloadOverrides;

/// Builds a valid [`PrepareRegisteredMemberPayload`].
#[must_use]
pub const fn build_prepare_registered_member_payload(
    _overrides: PrepareRegisteredMemberPayloadOverrides,
) -> PrepareRegisteredMemberPayload {
    PrepareRegisteredMemberPayload
}

/// Optional field overrides for [`build_idempotency_store_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractRunnerDepsOverrides;

/// Builds a valid [`IdempotencyStoreContractRunnerDeps`] taking handed `subject_factory` ahead of `overrides`.
#[must_use]
pub fn build_idempotency_store_contract_runner_deps(
    subject_factory: SharedIdempotencyStoreContractSubjectFactory,
    _overrides: IdempotencyStoreContractRunnerDepsOverrides,
) -> IdempotencyStoreContractRunnerDeps {
    IdempotencyStoreContractRunnerDeps { subject_factory }
}

/// Optional field overrides for [`build_idempotency_store_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractRunnerParamsOverrides {
    /// Optional replacement `32`-byte PRNG `seed`.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement `generated_cases_per_operation`.
    pub generated_cases_per_operation: Option<u16>,
}

/// Builds a valid [`IdempotencyStoreContractRunnerParams`] with `generated_cases_per_operation >= 1`.
#[must_use]
pub fn build_idempotency_store_contract_runner_params(
    overrides: IdempotencyStoreContractRunnerParamsOverrides,
) -> IdempotencyStoreContractRunnerParams {
    IdempotencyStoreContractRunnerParams {
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        generated_cases_per_operation: overrides
            .generated_cases_per_operation
            .unwrap_or(DEFAULT_GENERATED_CASES_PER_OPERATION),
    }
}

/// Optional field overrides for [`build_idempotency_store_contract_runner_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractRunnerPayloadOverrides;

/// Builds a valid [`IdempotencyStoreContractRunnerPayload`].
#[must_use]
pub const fn build_idempotency_store_contract_runner_payload(
    _overrides: IdempotencyStoreContractRunnerPayloadOverrides,
) -> IdempotencyStoreContractRunnerPayload {
    IdempotencyStoreContractRunnerPayload
}

/// Optional field overrides for [`build_idempotency_store_contract_report`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdempotencyStoreContractReportOverrides {
    /// Optional replacement [`IdempotencyStoreContractKind`].
    pub contract_kind: Option<IdempotencyStoreContractKind>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub member_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement `verified_case_count`.
    pub verified_case_count: Option<u32>,
}

/// Builds a valid [`IdempotencyStoreContractReport`].
#[must_use]
pub fn build_idempotency_store_contract_report(
    overrides: IdempotencyStoreContractReportOverrides,
) -> IdempotencyStoreContractReport {
    IdempotencyStoreContractReport {
        contract_kind: overrides
            .contract_kind
            .unwrap_or(IdempotencyStoreContractKind::Producer),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        verified_case_count: overrides
            .verified_case_count
            .unwrap_or(DEFAULT_REPORT_VERIFIED_CASES),
    }
}

/// Production-typed function mock implementing [`RunIdempotencyStoreContractFn`] for the producer contract suite.
pub fn mock_run_idempotency_store_producer_contract(
    _deps: &IdempotencyStoreContractRunnerDeps,
    _params: IdempotencyStoreContractRunnerParams,
    _payload: IdempotencyStoreContractRunnerPayload,
) -> IdempotencyStoreContractRunnerReturn {
    Ok(build_idempotency_store_contract_report(
        IdempotencyStoreContractReportOverrides {
            contract_kind: Some(IdempotencyStoreContractKind::Producer),
            ..Default::default()
        },
    ))
}

/// Production-typed function mock implementing [`RunIdempotencyStoreContractFn`] for the consumer contract suite.
pub fn mock_run_idempotency_store_consumer_contract(
    _deps: &IdempotencyStoreContractRunnerDeps,
    _params: IdempotencyStoreContractRunnerParams,
    _payload: IdempotencyStoreContractRunnerPayload,
) -> IdempotencyStoreContractRunnerReturn {
    Ok(build_idempotency_store_contract_report(
        IdempotencyStoreContractReportOverrides {
            contract_kind: Some(IdempotencyStoreContractKind::Consumer),
            ..Default::default()
        },
    ))
}

const _: RunIdempotencyStoreContractFn = mock_run_idempotency_store_producer_contract;
const _: RunIdempotencyStoreContractFn = mock_run_idempotency_store_consumer_contract;

struct ThreadParkWaker {
    thread: Thread,
}

impl Wake for ThreadParkWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

pub(super) fn block_on_future<F: Future>(future: F) -> F::Output {
    let mut pinned: Pin<&mut F> = std::pin::pin!(future);
    let waker = Waker::from(Arc::new(ThreadParkWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

pub(super) fn prepare_fresh_member(
    deps: &IdempotencyStoreContractRunnerDeps,
    contract_kind: IdempotencyStoreContractKind,
) -> InternalSubjectMemberReturn {
    deps.subject_factory
        .prepare_registered_member(
            PrepareRegisteredMemberParams,
            PrepareRegisteredMemberPayload,
        )
        .map_err(
            |err| IdempotencyStoreContractViolation::SubjectPreparation {
                contract_kind,
                source: Box::new(err),
            },
        )
}

pub(super) fn verify_recovered_custody_slot_receipt(
    operation_kind: IdempotencyStoreOperationKind,
    slot: &SingleUseCustodySlot,
) -> InternalContractCheckReturn {
    let slot_form = slot.slot_form();
    let decoded_ok = match slot.borrow_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => {
            if let SingleUseCustodySlotForm::RawWrapper(f) = slot_form {
                wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form: f })
                    .is_ok()
                    && wrapper.expose_for_custody().is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::DeploymentAllocation(product) => {
            if let SingleUseCustodySlotForm::DeploymentAllocation(f) = slot_form {
                product
                    .decode_receipt(DeploymentIdReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::IssuanceSecret(product) => {
            if let SingleUseCustodySlotForm::IssuanceSecret(f) = slot_form {
                product
                    .decode_receipt(IssuanceSecretProductReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::SignedIntent(product) => {
            if let SingleUseCustodySlotForm::SignedIntent(f) = slot_form {
                product
                    .decode_receipt(SignedIntentReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
        SingleUseCustodyValue::ClaimVoucher(product) => {
            if let SingleUseCustodySlotForm::ClaimVoucher(f) = slot_form {
                product
                    .decode_receipt(ClaimVoucherReceiptParams { accepted_form: f })
                    .is_ok()
            } else {
                false
            }
        }
    };
    if decoded_ok {
        Ok(())
    } else {
        Err(
            IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                operation_kind,
                slot_form,
            },
        )
    }
}

pub(super) fn verify_recovered_single_use_inputs_receipts(
    operation_kind: IdempotencyStoreOperationKind,
    inputs: &RecoveredSingleUseInputs,
) -> InternalContractCheckReturn {
    for raw in &inputs.raw_wrappers {
        if raw
            .wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: raw.slot_form,
            })
            .is_err()
            || raw.wrapper.expose_for_custody().is_err()
        {
            return Err(
                IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                    operation_kind,
                    slot_form: SingleUseCustodySlotForm::RawWrapper(raw.slot_form),
                },
            );
        }
    }
    for dep in &inputs.deployment_allocations {
        if dep
            .product
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: dep.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                    operation_kind,
                    slot_form: SingleUseCustodySlotForm::DeploymentAllocation(dep.slot_form),
                },
            );
        }
    }
    for iss in &inputs.issuance_secrets {
        if iss
            .product
            .decode_receipt(IssuanceSecretProductReceiptParams {
                accepted_form: iss.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                    operation_kind,
                    slot_form: SingleUseCustodySlotForm::IssuanceSecret(iss.slot_form),
                },
            );
        }
    }
    for intent in &inputs.signed_intents {
        if intent
            .product
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: intent.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                    operation_kind,
                    slot_form: SingleUseCustodySlotForm::SignedIntent(intent.slot_form),
                },
            );
        }
    }
    for voucher in &inputs.claim_vouchers {
        if voucher
            .product
            .decode_receipt(ClaimVoucherReceiptParams {
                accepted_form: voucher.slot_form,
            })
            .is_err()
        {
            return Err(
                IdempotencyStoreContractViolation::ReceiptDecoderConformance {
                    operation_kind,
                    slot_form: SingleUseCustodySlotForm::ClaimVoucher(voucher.slot_form),
                },
            );
        }
    }
    Ok(())
}
