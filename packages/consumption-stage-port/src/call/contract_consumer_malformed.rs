//! Seeded `proptest` malformed-encoding probes across all 22 `protocol-products` `arb_malformed_*` generators with constant-time single-use move recovery and secret-free diagnostic verification for [`super::run_consumption_stage_consumer_contract`].

#![allow(clippy::expect_used)]

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor, arb_malformed_deployment_id,
    arb_malformed_entitlement_id, arb_malformed_interval_index, arb_malformed_parameter_set_digest,
    arb_malformed_principal_id,
};
use protocol_products::key_commitment::arb_malformed_handshake_key_commitment;

use crate::declaration::{
    AttemptContext, AttemptContextConstructorParams, AuthorizeAttemptInput,
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionStageInput,
    ConsumptionStagePayload, ConsumptionStagePlanParams, UnwrapAndDecryptGroupInput,
};
use crate::error::ConsumptionStageDisposition;

use super::contract_consumer::ConsumerProbeContext;
use super::contract_consumer_malformed_unwrap::generate_unwrap_probes_for_sample;
use super::contract_forms::{
    diagnostic_text_leaks_any_secret, make_seeded_single_use_pair, mix_u64,
    verify_single_use_move_recovery,
};
use super::dispatch::call_consumption_stage;
use super::interface::ConsumptionStageCallParams;
use super::interface_contract::{
    ConsumptionStageConsumerBaselineUnwrap, ConsumptionStageContractCheck,
    ConsumptionStageContractError,
};

fn checked_inc(count: &mut usize) {
    *count = count.checked_add(1_usize).unwrap_or(usize::MAX);
}

pub(super) fn seeded_test_runner(seed: u64) -> TestRunner {
    let mut seed_bytes = [0_u8; 32];
    for chunk_idx in 0_usize..4_usize {
        let word = mix_u64(seed ^ u64::try_from(chunk_idx).unwrap_or(0_u64));
        let start = chunk_idx.saturating_mul(8);
        let end = start.saturating_add(8);
        if let Some(slice) = seed_bytes.get_mut(start..end) {
            slice.copy_from_slice(&word.to_le_bytes());
        }
    }
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    TestRunner::new_with_rng(Config::default(), rng)
}

pub(super) fn next_sample<S: Strategy>(runner: &mut TestRunner, strategy: &S) -> S::Value {
    let tree = strategy
        .new_tree(runner)
        .expect("protocol-products malformed strategy builds deterministic ValueTree");
    tree.current()
}

pub(super) fn next_pair_sample<S: Strategy>(
    runner: &mut TestRunner,
    strategy: &S,
) -> (S::Value, S::Value) {
    let tree = strategy
        .new_tree(runner)
        .expect("protocol-products malformed single-use strategy builds ValueTree");
    (tree.current(), tree.current())
}

fn rebuild_attempt_context(
    base: &AttemptContext,
    mut update: impl FnMut(&mut AttemptContextConstructorParams),
) -> AttemptContext {
    let mut params = AttemptContextConstructorParams {
        asset_root: base.asset_root(),
        deployment_id: base.deployment_id().clone(),
        parameter_set_digest: base.parameter_set_digest().clone(),
        group_index: base.group_index(),
        entitlement_contract: base.entitlement_contract().clone(),
        entitlement_id: base.entitlement_id().clone(),
        holder_identity: base.holder_identity().clone(),
        bound_handshake_key: base.bound_handshake_key().clone(),
        device_key_commitment: base.device_key_commitment().clone(),
        interval_index: base.interval_index().clone(),
        declared_tier: base.declared_tier(),
        settlement_reference: base.settlement_reference(),
    };
    update(&mut params);
    AttemptContext::try_new(params)
        .expect("malformed sub-product preserves accepted form descriptors")
}

pub(super) fn build_unwrap_input_from_baseline(
    base: &ConsumptionStageConsumerBaselineUnwrap,
    single_use_decrypt_inputs: Vec<ConsumptionDecryptSingleUseInputs>,
) -> UnwrapAndDecryptGroupInput {
    UnwrapAndDecryptGroupInput {
        attempt_context: base.attempt_context.clone(),
        hash_card: base.hash_card.clone(),
        compatibility_statement: base.compatibility_statement.clone(),
        release_compatibility_set: base.release_compatibility_set.clone(),
        piece_geometry: base.piece_geometry.clone(),
        group_index: base.group_index.clone(),
        ciphertext_slice: base.ciphertext_slice.clone(),
        sidecar_slice: base.sidecar_slice.clone(),
        plaintext_root: base.plaintext_root.clone(),
        plaintext_outboard: base.plaintext_outboard.clone(),
        verification_secret: base.verification_secret.clone(),
        ciphertext_locator: base.ciphertext_locator.clone(),
        sidecar_locator: base.sidecar_locator.clone(),
        parameter_set: base.parameter_set.clone(),
        envelope: base.envelope.clone(),
        envelope_secret_key: base.envelope_secret_key.clone(),
        sidecar_entry: base.sidecar_entry.clone(),
        single_use_decrypt_inputs,
        piece_range_count: base.piece_range_count,
    }
}

pub(super) struct MalformedVerificationCounts {
    pub(super) malformed_samples_refused: usize,
    pub(super) single_use_recoveries_verified: usize,
}

pub(super) struct OwnedMalformedProbe {
    pub(super) plan_params: ConsumptionStagePlanParams,
    pub(super) payload: ConsumptionStagePayload,
    pub(super) slot: ConsumptionInputSlot,
    pub(super) sample_index: u16,
    pub(super) control_single_use: Vec<ConsumptionDecryptSingleUseInputs>,
    pub(super) secret_canaries: Vec<Vec<u8>>,
}

async fn run_malformed_probe(
    ctx: &ConsumerProbeContext<'_>,
    probe: OwnedMalformedProbe,
    counts: &mut MalformedVerificationCounts,
) -> Result<(), ConsumptionStageContractError> {
    let result = call_consumption_stage(
        ctx.call_deps,
        ConsumptionStageCallParams {
            identifier: ctx.identifier,
            plan_params: probe.plan_params,
        },
        probe.payload,
    )
    .await;
    let Err(error) = result else {
        return Err(ConsumptionStageContractError::MalformedEncodingAccepted {
            slot: probe.slot,
            sample_index: probe.sample_index,
        });
    };
    if error.disposition() != ConsumptionStageDisposition::ValueRefusal {
        return Err(
            ConsumptionStageContractError::MalformedEncodingWrongDisposition {
                slot: probe.slot,
                sample_index: probe.sample_index,
                actual_disposition: error.disposition(),
            },
        );
    }
    let debug_text = format!("{error:?}");
    let display_text = format!("{error}");
    if diagnostic_text_leaks_any_secret(&debug_text, &probe.secret_canaries)
        || diagnostic_text_leaks_any_secret(&display_text, &probe.secret_canaries)
    {
        return Err(
            ConsumptionStageContractError::DiagnosticSecretLeakDetected {
                check: ConsumptionStageContractCheck::ConsumerSingleUseMoveRecovery,
            },
        );
    }
    let recovered = error.into_unconsumed_single_use_inputs();
    verify_single_use_move_recovery(probe.slot, &probe.control_single_use, &recovered)?;
    checked_inc(&mut counts.malformed_samples_refused);
    if !probe.control_single_use.is_empty() {
        checked_inc(&mut counts.single_use_recoveries_verified);
    }
    Ok(())
}

fn generate_attempt_context_probes_for_sample(
    ctx: &ConsumerProbeContext<'_>,
    sample_index: u16,
) -> Vec<OwnedMalformedProbe> {
    let sample_seed = mix_u64(ctx.seed ^ 0xA77E_0000_u64 ^ u64::from(sample_index));
    let mut runner = seeded_test_runner(sample_seed);
    let auth = ctx.baseline_plan.authorization_form();
    let s_deploy = arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64);
    let s_digest =
        arb_malformed_parameter_set_digest(ParameterSetDigestFormDescriptor::CanonicalBytes64);
    let s_principal = arb_malformed_principal_id(auth.principal_form());
    let s_entitlement = arb_malformed_entitlement_id(auth.entitlement_form());
    let s_handshake = arb_malformed_handshake_key_commitment(auth.handshake_key_form());
    let s_interval = arb_malformed_interval_index(auth.interval_form());

    let mutated_contexts = [
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.deployment_id = next_sample(&mut runner, &s_deploy);
        }),
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.parameter_set_digest = next_sample(&mut runner, &s_digest);
        }),
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.holder_identity = next_sample(&mut runner, &s_principal);
        }),
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.entitlement_id = next_sample(&mut runner, &s_entitlement);
        }),
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.bound_handshake_key = next_sample(&mut runner, &s_handshake);
        }),
        rebuild_attempt_context(ctx.baseline_attempt_context, |p| {
            p.interval_index = next_sample(&mut runner, &s_interval);
        }),
    ];

    let mut probes = Vec::with_capacity(mutated_contexts.len());
    for (sub_idx, bad_ctx) in mutated_contexts.into_iter().enumerate() {
        if let Some(base) = ctx.baseline_unwrap {
            let pair_seed =
                mix_u64(sample_seed ^ u64::try_from(sub_idx).unwrap_or(0_u64).rotate_left(16));
            let pair = make_seeded_single_use_pair(base, &base.plan_params, pair_seed);
            let mut unwrap_in = build_unwrap_input_from_baseline(base, pair.probe);
            unwrap_in.attempt_context = bad_ctx;
            probes.push(OwnedMalformedProbe {
                plan_params: base.plan_params.clone(),
                payload: ConsumptionStagePayload {
                    execution_context: base.execution_context,
                    input: ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(Box::new(
                        unwrap_in,
                    )),
                },
                slot: ConsumptionInputSlot::AttemptContext,
                sample_index,
                control_single_use: pair.control,
                secret_canaries: pair.secret_canaries,
            });
        } else {
            probes.push(OwnedMalformedProbe {
                plan_params: ctx.baseline_plan.clone(),
                payload: ConsumptionStagePayload {
                    execution_context: ctx.baseline_execution_context,
                    input: ConsumptionStageInput::AuthorizeAttempt(AuthorizeAttemptInput {
                        attempt_contexts: vec![bad_ctx],
                        page_offset: 0_u32,
                        page_limit: 1_u16,
                    }),
                },
                slot: ConsumptionInputSlot::AttemptContext,
                sample_index,
                control_single_use: Vec::new(),
                secret_canaries: Vec::new(),
            });
        }
    }
    probes
}

pub(super) async fn verify_malformed_encodings_refused(
    ctx: &ConsumerProbeContext<'_>,
    samples_per_slot: u16,
) -> Result<MalformedVerificationCounts, ConsumptionStageContractError> {
    let mut counts = MalformedVerificationCounts {
        malformed_samples_refused: 0_usize,
        single_use_recoveries_verified: 0_usize,
    };

    for sample_index in 0..samples_per_slot {
        let attempt_probes = generate_attempt_context_probes_for_sample(ctx, sample_index);
        for probe in attempt_probes {
            run_malformed_probe(ctx, probe, &mut counts).await?;
        }
        if let Some(base) = ctx.baseline_unwrap {
            let unwrap_probes = generate_unwrap_probes_for_sample(base, ctx.seed, sample_index);
            for probe in unwrap_probes {
                run_malformed_probe(ctx, probe, &mut counts).await?;
            }
        }
    }

    Ok(counts)
}
