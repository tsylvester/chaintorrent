//! Internal `#[cfg(any(test, feature = "test-support"))]` seeded `proptest` sample drawer, constant-time single-use move-recovery verifiers, operation-mismatch verifier, and probe executors for [`super::consumer_malformed_suites`].

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProduct, WrapCoinsProductConstructorParamsOverrides,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, SignedIntentProduct,
    build_signed_intent_product,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    IdentityStageCallParams, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageInputSlot, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
    IdentityStagePayload, IdentityStagePlanParameters, IdentityStageUnconsumedInputs,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageUnconsumedInputForm,
};
use crate::port::IdentityStageCallReturn;

use super::call_identity_stage;
use super::contract_checks::{collect_secret_samples_from_fresh, error_diagnostics_leak_secrets};
use super::interface_contract::{
    IdentityStageContractCheck, IdentityStageContractDeps, IdentityStageContractError,
};

const PRESENCE_NONCE_LEN: usize = 32;

fn make_seed_bytes(seed: u64, slot_salt: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    let mixed = seed.wrapping_add(slot_salt.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let a = mixed.to_le_bytes();
    let b = mixed.rotate_left(17).to_le_bytes();
    let c = mixed.rotate_left(33).to_le_bytes();
    let d = mixed.rotate_left(49).to_le_bytes();
    out[0..8].copy_from_slice(&a);
    out[8..16].copy_from_slice(&b);
    out[16..24].copy_from_slice(&c);
    out[24..32].copy_from_slice(&d);
    out
}

pub(super) fn draw_samples<S: Strategy>(
    strategy: S,
    seed: u64,
    slot_salt: u64,
    count: u16,
) -> Vec<S::Value> {
    let seed_bytes = make_seed_bytes(seed, slot_salt);
    let mut runner = TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes),
    );
    let mut samples = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        if let Ok(tree) = strategy.new_tree(&mut runner) {
            samples.push(tree.current());
        }
    }
    samples
}

pub(super) fn fresh_signed_intent_pair(
    form: SignedIntentFormDescriptor,
) -> (SignedIntentProduct, SignedIntentProduct) {
    let make = || {
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(form),
            view: None,
        })
    };
    (make(), make())
}

pub(super) fn fresh_pairing_single_use_pair(
    coins_form: WrapCoinsFormDescriptor,
) -> (
    (WrapCoinsProduct, SingleUseWrapper),
    (WrapCoinsProduct, SingleUseWrapper),
) {
    let make_coins = || {
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(coins_form),
            view: None,
        })
    };
    let make_presence = || {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: PRESENCE_NONCE_LEN,
            }),
            material: None,
        })
    };
    (
        (make_coins(), make_presence()),
        (make_coins(), make_presence()),
    )
}

pub(super) fn verify_signed_intent_recovery(
    slot: IdentityStageInputSlot,
    err: IdentityStageError,
    expected_intent: SignedIntentProduct,
) -> Result<(), IdentityStageContractError> {
    let expected_form =
        IdentityStageUnconsumedInputForm::SignedIntent(expected_intent.form_descriptor());
    let actual_form = err.unconsumed_input_form();
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            if bool::from(recovered.ct_eq(&expected_intent)) {
                Ok(())
            } else {
                Err(IdentityStageContractError::SingleUseMoveRecoveryViolation {
                    slot,
                    expected_form,
                    actual_form,
                })
            }
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            Err(IdentityStageContractError::SingleUseMoveRecoveryViolation {
                slot,
                expected_form,
                actual_form,
            })
        }
    }
}

fn verify_pairing_recovery(
    slot: IdentityStageInputSlot,
    err: IdentityStageError,
    expected_coins: WrapCoinsProduct,
    expected_presence: SingleUseWrapper,
) -> Result<(), IdentityStageContractError> {
    let expected_form = IdentityStageUnconsumedInputForm::PairwisePairing {
        pairwise_wrap_coins: expected_coins.form_descriptor(),
        presence_confirmation: expected_presence.form_descriptor(),
    };
    let actual_form = err.unconsumed_input_form();
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::PairwisePairing {
            pairwise_wrap_coins,
            presence_confirmation,
        } => {
            let coins_match = bool::from(pairwise_wrap_coins.ct_eq(&expected_coins));
            let presence_match = bool::from(presence_confirmation.ct_eq(&expected_presence));
            if coins_match && presence_match {
                Ok(())
            } else {
                Err(IdentityStageContractError::SingleUseMoveRecoveryViolation {
                    slot,
                    expected_form,
                    actual_form,
                })
            }
        }
        IdentityStageUnconsumedInputs::None | IdentityStageUnconsumedInputs::SignedIntent(_) => {
            Err(IdentityStageContractError::SingleUseMoveRecoveryViolation {
                slot,
                expected_form,
                actual_form,
            })
        }
    }
}

pub(super) fn verify_operation_mismatch_probe_outcome(
    expected_operation: IdentityStageOperationKind,
    outcome: IdentityStageCallReturn,
) -> Result<IdentityStageError, IdentityStageContractError> {
    match outcome {
        Ok(_) => Err(IdentityStageContractError::OperationMismatchAccepted { expected_operation }),
        Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => Ok(err),
        Err(_) => Err(IdentityStageContractError::OperationMismatchAccepted { expected_operation }),
    }
}

pub(super) struct MalformedProbeCounters {
    pub malformed_samples_refused: usize,
    pub single_use_recoveries_verified: usize,
}

pub(super) struct SignedIntentMalformedProbe {
    pub identifier: IdentityStageIdentifier,
    pub plan_params: IdentityStagePlanParameters,
    pub payload: IdentityStagePayload,
    pub slot: IdentityStageInputSlot,
    pub sample_index: u16,
    pub expected_intent: SignedIntentProduct,
}

pub(super) struct PairingMalformedProbe {
    pub identifier: IdentityStageIdentifier,
    pub plan_params: IdentityStagePlanParameters,
    pub payload: IdentityStagePayload,
    pub slot: IdentityStageInputSlot,
    pub sample_index: u16,
    pub expected_coins: WrapCoinsProduct,
    pub expected_presence: SingleUseWrapper,
}

pub(super) struct SignedIntentSlotContext<'a> {
    pub identifier: IdentityStageIdentifier,
    pub plan_params: &'a IdentityStagePlanParameters,
    pub idempotency_key: ExecutionStageIdempotencyKey,
    pub intent_form: SignedIntentFormDescriptor,
    pub slot: IdentityStageInputSlot,
}

pub(super) async fn execute_signed_intent_malformed_probe(
    deps: &IdentityStageContractDeps<'_>,
    probe: SignedIntentMalformedProbe,
    counters: &mut MalformedProbeCounters,
) -> Result<(), IdentityStageContractError> {
    let secrets = match &probe.payload.envelope {
        IdentityStageInvocationEnvelope::Fresh(input) => collect_secret_samples_from_fresh(input),
        IdentityStageInvocationEnvelope::ResumeByKey => Vec::new(),
    };
    let outcome = call_identity_stage(
        deps.call_deps,
        IdentityStageCallParams {
            identifier: probe.identifier,
            plan_params: probe.plan_params,
        },
        probe.payload,
    )
    .await;
    let err = match outcome {
        Ok(_) => {
            return Err(IdentityStageContractError::MalformedEncodingAccepted {
                slot: probe.slot,
                sample_index: probe.sample_index,
            });
        }
        Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => err,
        Err(err) => {
            return Err(
                IdentityStageContractError::MalformedEncodingWrongDisposition {
                    slot: probe.slot,
                    sample_index: probe.sample_index,
                    actual_disposition: err.disposition(),
                },
            );
        }
    };
    if error_diagnostics_leak_secrets(&err, &secrets) {
        return Err(IdentityStageContractError::DiagnosticSecretLeakDetected {
            check: IdentityStageContractCheck::ConsumerMalformedEncodingAndSingleUseRecovery,
        });
    }
    verify_signed_intent_recovery(probe.slot, err, probe.expected_intent)?;
    counters.malformed_samples_refused = counters.malformed_samples_refused.saturating_add(1);
    counters.single_use_recoveries_verified =
        counters.single_use_recoveries_verified.saturating_add(1);
    Ok(())
}

pub(super) async fn execute_pairing_malformed_probe(
    deps: &IdentityStageContractDeps<'_>,
    probe: PairingMalformedProbe,
    counters: &mut MalformedProbeCounters,
) -> Result<(), IdentityStageContractError> {
    let secrets = match &probe.payload.envelope {
        IdentityStageInvocationEnvelope::Fresh(input) => collect_secret_samples_from_fresh(input),
        IdentityStageInvocationEnvelope::ResumeByKey => Vec::new(),
    };
    let outcome = call_identity_stage(
        deps.call_deps,
        IdentityStageCallParams {
            identifier: probe.identifier,
            plan_params: probe.plan_params,
        },
        probe.payload,
    )
    .await;
    let err = match outcome {
        Ok(_) => {
            return Err(IdentityStageContractError::MalformedEncodingAccepted {
                slot: probe.slot,
                sample_index: probe.sample_index,
            });
        }
        Err(err) if err.disposition() == IdentityStageDisposition::ValueRefusal => err,
        Err(err) => {
            return Err(
                IdentityStageContractError::MalformedEncodingWrongDisposition {
                    slot: probe.slot,
                    sample_index: probe.sample_index,
                    actual_disposition: err.disposition(),
                },
            );
        }
    };
    if error_diagnostics_leak_secrets(&err, &secrets) {
        return Err(IdentityStageContractError::DiagnosticSecretLeakDetected {
            check: IdentityStageContractCheck::ConsumerMalformedEncodingAndSingleUseRecovery,
        });
    }
    verify_pairing_recovery(
        probe.slot,
        err,
        probe.expected_coins,
        probe.expected_presence,
    )?;
    counters.malformed_samples_refused = counters.malformed_samples_refused.saturating_add(1);
    counters.single_use_recoveries_verified =
        counters.single_use_recoveries_verified.saturating_add(1);
    Ok(())
}

pub(super) async fn run_signed_intent_slot_probes<T, F>(
    deps: &IdentityStageContractDeps<'_>,
    ctx: SignedIntentSlotContext<'_>,
    samples: Vec<T>,
    mut build_fresh: F,
    counters: &mut MalformedProbeCounters,
) -> Result<(), IdentityStageContractError>
where
    F: FnMut(T, SignedIntentProduct) -> Option<IdentityStageFreshInput>,
{
    for (idx, sample) in samples.into_iter().enumerate() {
        let sample_index = u16::try_from(idx).unwrap_or(u16::MAX);
        let (probe_intent, control_intent) = fresh_signed_intent_pair(ctx.intent_form);
        if let Some(fresh_input) = build_fresh(sample, probe_intent) {
            execute_signed_intent_malformed_probe(
                deps,
                SignedIntentMalformedProbe {
                    identifier: ctx.identifier,
                    plan_params: ctx.plan_params.clone(),
                    payload: IdentityStagePayload {
                        idempotency_key: ctx.idempotency_key,
                        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(fresh_input)),
                    },
                    slot: ctx.slot,
                    sample_index,
                    expected_intent: control_intent,
                },
                counters,
            )
            .await?;
        }
    }
    Ok(())
}
