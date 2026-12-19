//! Synchronous ChaCha `proptest` `ValueTree` drawing and dual-leg port invocation helpers for
//! [`super::run_storage_port_contract`].

use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::call::{StorageCallParams, call_storage};
use crate::declaration::{
    StorageCheckpointForm, StoragePlanParams, StorageTransactionForm,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_transaction_request_for_form,
    arb_single_use_storage_checkpoint_ticket_for_form, arb_storage_checkpoint_request_for_form,
    arb_storage_transaction_request_for_form,
};
use crate::error::StorageDisposition;
use crate::port::{StorageCallFuture, StoragePayload, StoragePortParams};

use super::interface_contract::{
    InternalPortContractStepReturn, InternalPortCpDrawReturn, InternalPortOptionalDrawReturn,
    InternalPortTicketDrawReturn, InternalPortTxDrawReturn, PortCaseTarget,
    PortContractStepFailure, PortExecutionLeg, PortExpectedRefusalCheck,
};
pub(super) use super::port_contract_cursor::{
    build_coherent_tx_payload, build_non_secret_single_use_vec, build_non_secret_unconsumed,
    build_secret_bearing_single_use_vec, build_ticket_from_view, draw_distinct_upsert_entries,
    plan_for_checkpoint, plan_for_transaction, select_scoped_checkpoint_schemas,
};

pub(super) const MAX_PORT_ASYNC_SHRINK_STEPS: usize = 24;

impl PortExecutionLeg {
    pub(super) const ALL: [Self; 2] = [Self::DirectPort, Self::FamilyCall];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::DirectPort => "direct_port_invoke",
            Self::FamilyCall => "family_call_storage",
        }
    }
}

pub(super) fn invoke_port_leg<'a>(
    leg: PortExecutionLeg,
    target: PortCaseTarget<'a>,
    plan_params: StoragePlanParams,
    payload: StoragePayload,
) -> StorageCallFuture<'a> {
    match leg {
        PortExecutionLeg::DirectPort => target
            .member
            .port
            .invoke(StoragePortParams { plan_params }, payload),
        PortExecutionLeg::FamilyCall => call_storage(
            target.call_deps,
            StorageCallParams {
                identifier: target.identifier,
                plan_params,
            },
            payload,
        ),
    }
}

pub(super) async fn assert_port_refusal_with_recovery(
    target: PortCaseTarget<'_>,
    check: PortExpectedRefusalCheck,
) -> InternalPortContractStepReturn {
    match invoke_port_leg(check.leg, target, check.plan_params, check.payload).await {
        Ok(_) => Err(PortContractStepFailure::Violation(format!(
            "leg `{}` spuriously accepted `{}`",
            check.leg.name(),
            check.context_label
        ))),
        Err(error) => {
            if error.disposition() != StorageDisposition::ValueRefusal {
                return Err(PortContractStepFailure::Violation(format!(
                    "leg `{}` `{}` returned `{}` instead of value_refusal",
                    check.leg.name(),
                    check.context_label,
                    error.disposition().name()
                )));
            }
            if error.into_unconsumed_single_use_inputs() != check.expected_recovered {
                return Err(PortContractStepFailure::Violation(format!(
                    "leg `{}` `{}` failed single-use move recovery",
                    check.leg.name(),
                    check.context_label
                )));
            }
            Ok(())
        }
    }
}

pub(super) fn derive_port_sample_seed(
    base_seed: u64,
    domain_salt: u64,
    wire_code: u8,
    case_index: u32,
) -> u64 {
    base_seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_u64)
        .wrapping_add(domain_salt.wrapping_mul(0xBF58_476D_1CE4_E5B9_u64))
        .wrapping_add(u64::from(wire_code).wrapping_mul(0x94D0_49BB_1331_11EB_u64))
        .wrapping_add(u64::from(case_index))
}

pub(super) fn expand_port_chacha_seed(sample_seed: u64, case_index: u32, sub_salt: u8) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    let s0 = sample_seed.to_be_bytes();
    let s1 = u64::from(case_index)
        .wrapping_mul(0xD6E8_FEB8_6659_FD93_u64)
        .to_be_bytes();
    let s2 = (sample_seed ^ u64::from(sub_salt)).to_le_bytes();
    let s3 = sample_seed
        .rotate_left(17)
        .wrapping_add(u64::from(sub_salt))
        .to_be_bytes();
    seed[0..8].copy_from_slice(&s0);
    seed[8..16].copy_from_slice(&s1);
    seed[16..24].copy_from_slice(&s2);
    seed[24..32].copy_from_slice(&s3);
    seed[31] |= 1_u8;
    seed
}

fn draw_port_tree<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    sample_seed: u64,
    case_index: u32,
    sub_salt: u8,
    decisions: &[bool],
) -> InternalPortOptionalDrawReturn<T> {
    let chacha_seed = expand_port_chacha_seed(sample_seed, case_index, sub_salt);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &chacha_seed),
    );
    let mut tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest strategy failed to build value tree: {reason}"))?;
    for &step_failed in decisions {
        let moved = if step_failed {
            tree.simplify()
        } else {
            tree.complicate()
        };
        if !moved {
            return Ok(None);
        }
    }
    Ok(Some(tree.current()))
}

pub(super) fn draw_valid_tx_request(
    form: StorageTransactionForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortTxDrawReturn {
    match draw_port_tree(
        arb_storage_transaction_request_for_form(form),
        sample_seed,
        case_index,
        1_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}

pub(super) fn draw_malformed_tx_request(
    form: StorageTransactionForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortTxDrawReturn {
    match draw_port_tree(
        arb_malformed_storage_transaction_request_for_form(form),
        sample_seed,
        case_index,
        2_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}

pub(super) fn draw_valid_cp_request(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortCpDrawReturn {
    match draw_port_tree(
        arb_storage_checkpoint_request_for_form(form),
        sample_seed,
        case_index,
        3_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}

pub(super) fn draw_malformed_cp_request(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortCpDrawReturn {
    match draw_port_tree(
        arb_malformed_storage_checkpoint_request_for_form(form),
        sample_seed,
        case_index,
        4_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}

pub(super) fn draw_valid_ticket(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortTicketDrawReturn {
    match draw_port_tree(
        arb_single_use_storage_checkpoint_ticket_for_form(form),
        sample_seed,
        case_index,
        5_u8,
        decisions,
    )? {
        Some(ticket) => Ok(ticket),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}

pub(super) fn draw_malformed_ticket(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalPortTicketDrawReturn {
    match draw_port_tree(
        arb_malformed_single_use_storage_checkpoint_ticket_for_form(form),
        sample_seed,
        case_index,
        6_u8,
        decisions,
    )? {
        Some(ticket) => Ok(ticket),
        None => Err(PortContractStepFailure::ShrinkExhausted),
    }
}
