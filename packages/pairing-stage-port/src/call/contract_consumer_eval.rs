//! Accepted, negative, malformed-slot, and regression-replay evaluation helpers for [`super::contract_consumer`].

use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use subtle::ConstantTimeEq;

use crate::declaration::{
    MIN_PAIRING_SESSION_NONCE, PairingRecoverableSingleUseInputs, PairingStagePlanParams,
    VerifiedAdmissionSettlementTier,
};
use crate::error::{PairingRecoverableInputsKind, PairingStageDisposition};
use crate::port::PairingStagePayload;

use super::call_dispatch::invoke_pairing_stage;
use super::contract_consumer_cases::{
    OutsideBoundKind, UnacceptedDescriptorKind, apply_outside_bound_mutation,
    apply_unaccepted_descriptor_mutation, build_standalone_payload_for_plan,
    expected_recovery_for_payload,
};
use super::contract_consumer_malformed::{
    MalformedProductSample, advance_malformed_slot_bundle_shrink,
    apply_malformed_sample_to_payload, materialize_malformed_slot_bundle,
};
use super::contract_session_chain::{
    ChainedPrepFailure, ChainedSessionPrepParams, prepare_chained_session_payload,
};
use super::contract_shared::{
    SessionSeedBundle, advance_session_seed_bundle_shrink, materialize_session_seed_bundle,
};
use super::interface::{PairingStageCallDeps, PairingStageCallParams};
use super::interface_contract::{
    MAX_PAIRING_SHRINK_STEPS, PAIRING_CONTRACT_SEED_BYTES, PairingConsumerContractCheck,
    PairingConsumerRegressionCase, PairingMalformedProductSlot, PairingStageConsumerContractError,
    PairingStageConsumerContractParams,
};

pub(super) struct AcceptedRunSpec<'a> {
    pub(super) check: PairingConsumerContractCheck,
    pub(super) plan_params: &'a PairingStagePlanParams,
    pub(super) observed_tier: VerifiedAdmissionSettlementTier,
    pub(super) explicit_session_nonce: u64,
    pub(super) minimum_unspent_session_nonce: u64,
    pub(super) case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    pub(super) initial_shrink_trace: Vec<bool>,
    pub(super) shrink_on_failure: bool,
}

pub(super) struct MalformedRunSpec<'a> {
    pub(super) plan_params: &'a PairingStagePlanParams,
    pub(super) slot: PairingMalformedProductSlot,
    pub(super) case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    pub(super) initial_shrink_trace: Vec<bool>,
    pub(super) shrink_on_failure: bool,
}

struct MalformedPair {
    bundle: SessionSeedBundle,
    sample: MalformedProductSample,
    snapshot_bundle: SessionSeedBundle,
    snapshot_sample: MalformedProductSample,
}

pub(super) fn default_regression_for_plan(
    check: PairingConsumerContractCheck,
    plan_params: &PairingStagePlanParams,
    malformed_slot: Option<PairingMalformedProductSlot>,
    case_seed: [u8; PAIRING_CONTRACT_SEED_BYTES],
    shrink_trace: Vec<bool>,
) -> PairingConsumerRegressionCase {
    PairingConsumerRegressionCase {
        check,
        plan_params: plan_params.clone(),
        malformed_slot,
        observed_settlement_tier: plan_params.minimum_admission_tier().into_settlement_tier(),
        replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
        requested_session_kdf: SuiteKdfIdentifier::Kmac256,
        explicit_session_nonce: MIN_PAIRING_SESSION_NONCE,
        minimum_unspent_session_nonce: MIN_PAIRING_SESSION_NONCE,
        case_seed,
        shrink_trace,
    }
}

pub(super) fn build_standalone_pair_from_regression(
    regression: &PairingConsumerRegressionCase,
) -> Result<(PairingStagePayload, PairingStagePayload), Box<PairingStageConsumerContractError>> {
    let bundle = materialize_session_seed_bundle(
        &regression.plan_params,
        regression.case_seed,
        &regression.shrink_trace,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let snap_bundle = materialize_session_seed_bundle(
        &regression.plan_params,
        regression.case_seed,
        &regression.shrink_trace,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let payload = build_standalone_payload_for_plan(
        &regression.plan_params,
        regression.observed_settlement_tier,
        regression.replay_keying_mode,
        regression.requested_session_kdf,
        regression.explicit_session_nonce,
        regression.minimum_unspent_session_nonce,
        bundle,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let snap_payload = build_standalone_payload_for_plan(
        &regression.plan_params,
        regression.observed_settlement_tier,
        regression.replay_keying_mode,
        regression.requested_session_kdf,
        regression.explicit_session_nonce,
        regression.minimum_unspent_session_nonce,
        snap_bundle,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    Ok((payload, snap_payload))
}

async fn evaluate_accepted_case(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    regression: &PairingConsumerRegressionCase,
    observed_tier: VerifiedAdmissionSettlementTier,
    bundle: SessionSeedBundle,
) -> Result<(), Box<PairingStageConsumerContractError>> {
    let prepared = prepare_chained_session_payload(
        deps,
        ChainedSessionPrepParams {
            identifier: params.identifier,
            declaration: &params.declaration,
            plan_params: &regression.plan_params,
            observed_admission_tier: observed_tier,
            explicit_session_nonce: regression.explicit_session_nonce,
            minimum_unspent_session_nonce: regression.minimum_unspent_session_nonce,
        },
        bundle,
    )
    .await
    .map_err(|failure| match failure {
        ChainedPrepFailure::Generator(detail) => {
            PairingStageConsumerContractError::GeneratorFailure { detail }
        }
        ChainedPrepFailure::UpstreamCall { error, .. } => {
            PairingStageConsumerContractError::AcceptedInputRejected {
                check: regression.check,
                minimized_regression: Box::new(regression.clone()),
                error: *error,
            }
        }
        ChainedPrepFailure::UpstreamWrongOutputKind { actual_kind, .. } => {
            PairingStageConsumerContractError::GeneratorFailure {
                detail: format!(
                    "upstream chained call returned unexpected output kind {}",
                    actual_kind.name()
                ),
            }
        }
    })?;

    invoke_pairing_stage(
        deps,
        PairingStageCallParams {
            identifier: params.identifier,
            plan_params: regression.plan_params.clone(),
        },
        prepared.payload,
    )
    .await
    .map(|_| ())
    .map_err(|error| {
        Box::new(PairingStageConsumerContractError::AcceptedInputRejected {
            check: regression.check,
            minimized_regression: Box::new(regression.clone()),
            error,
        })
    })
}

pub(super) async fn run_and_shrink_accepted_case(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    spec: AcceptedRunSpec<'_>,
) -> Result<(), Box<PairingStageConsumerContractError>> {
    let initial_bundle = materialize_session_seed_bundle(
        spec.plan_params,
        spec.case_seed,
        &spec.initial_shrink_trace,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let mut initial_reg = default_regression_for_plan(
        spec.check,
        spec.plan_params,
        None,
        spec.case_seed,
        spec.initial_shrink_trace.clone(),
    );
    initial_reg.observed_settlement_tier = spec.observed_tier.into_settlement_tier();
    initial_reg.explicit_session_nonce = spec.explicit_session_nonce;
    initial_reg.minimum_unspent_session_nonce = spec.minimum_unspent_session_nonce;

    let Err(mut best_err) = evaluate_accepted_case(
        deps,
        params,
        &initial_reg,
        spec.observed_tier,
        initial_bundle,
    )
    .await
    else {
        return Ok(());
    };
    if !spec.shrink_on_failure {
        return Err(best_err);
    }

    let mut trace = spec.initial_shrink_trace;
    let mut last_failed = true;
    while trace.len() < MAX_PAIRING_SHRINK_STEPS {
        let next = advance_session_seed_bundle_shrink(
            spec.plan_params,
            spec.case_seed,
            &trace,
            last_failed,
        )
        .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
        let Some((step_dir, candidate_bundle)) = next else {
            break;
        };
        trace.push(step_dir);
        let candidate_reg = PairingConsumerRegressionCase {
            shrink_trace: trace.clone(),
            ..initial_reg.clone()
        };
        match evaluate_accepted_case(
            deps,
            params,
            &candidate_reg,
            spec.observed_tier,
            candidate_bundle,
        )
        .await
        {
            Ok(()) => {
                last_failed = false;
            }
            Err(err) => {
                last_failed = true;
                best_err = err;
            }
        }
    }
    Err(best_err)
}

pub(super) async fn verify_negative_call(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    regression: &PairingConsumerRegressionCase,
    payload: PairingStagePayload,
    expected_recovery: (
        PairingRecoverableInputsKind,
        PairingRecoverableSingleUseInputs,
    ),
) -> Result<(), Box<PairingStageConsumerContractError>> {
    let (expected_kind, expected_inputs) = expected_recovery;
    match invoke_pairing_stage(
        deps,
        PairingStageCallParams {
            identifier: params.identifier,
            plan_params: regression.plan_params.clone(),
        },
        payload,
    )
    .await
    {
        Ok(output) => Err(Box::new(
            PairingStageConsumerContractError::RejectedInputUnexpectedlyAccepted {
                check: regression.check,
                minimized_regression: Box::new(regression.clone()),
                actual_output_kind: output.kind(),
            },
        )),
        Err(error) => {
            let actual_disposition = error.disposition();
            if actual_disposition != PairingStageDisposition::ValueRefusal {
                return Err(Box::new(
                    PairingStageConsumerContractError::UnexpectedRefusalDisposition {
                        check: regression.check,
                        minimized_regression: Box::new(regression.clone()),
                        expected_disposition: PairingStageDisposition::ValueRefusal,
                        actual_disposition,
                    },
                ));
            }
            let actual_kind = error.recoverable_inputs_kind();
            let recovered = error.into_recoverable_single_use_inputs();
            if actual_kind != expected_kind || !bool::from(recovered.ct_eq(&expected_inputs)) {
                return Err(Box::new(
                    PairingStageConsumerContractError::SingleUseInputNotRecoveredIntact {
                        check: regression.check,
                        minimized_regression: Box::new(regression.clone()),
                        expected_kind,
                        actual_kind,
                    },
                ));
            }
            Ok(())
        }
    }
}

async fn evaluate_malformed_slot_case(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    regression: &PairingConsumerRegressionCase,
    slot: PairingMalformedProductSlot,
    pair: MalformedPair,
) -> Result<bool, Box<PairingStageConsumerContractError>> {
    let mut payload = build_standalone_payload_for_plan(
        &regression.plan_params,
        regression.observed_settlement_tier,
        regression.replay_keying_mode,
        regression.requested_session_kdf,
        regression.explicit_session_nonce,
        regression.minimum_unspent_session_nonce,
        pair.bundle,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let applied =
        apply_malformed_sample_to_payload(&regression.plan_params, &mut payload, pair.sample)
            .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    if !applied {
        return Ok(false);
    }

    let mut snapshot_payload = build_standalone_payload_for_plan(
        &regression.plan_params,
        regression.observed_settlement_tier,
        regression.replay_keying_mode,
        regression.requested_session_kdf,
        regression.explicit_session_nonce,
        regression.minimum_unspent_session_nonce,
        pair.snapshot_bundle,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let _ = apply_malformed_sample_to_payload(
        &regression.plan_params,
        &mut snapshot_payload,
        pair.snapshot_sample,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let expected = expected_recovery_for_payload(snapshot_payload);

    let reg_with_slot = PairingConsumerRegressionCase {
        malformed_slot: Some(slot),
        ..regression.clone()
    };
    verify_negative_call(deps, params, &reg_with_slot, payload, expected).await?;
    Ok(true)
}

pub(super) async fn run_and_shrink_malformed_slot_case(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    spec: MalformedRunSpec<'_>,
) -> Result<bool, Box<PairingStageConsumerContractError>> {
    let (bundle, sample) = materialize_malformed_slot_bundle(
        spec.plan_params,
        spec.slot,
        spec.case_seed,
        &spec.initial_shrink_trace,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let (snapshot_bundle, snapshot_sample) = materialize_malformed_slot_bundle(
        spec.plan_params,
        spec.slot,
        spec.case_seed,
        &spec.initial_shrink_trace,
    )
    .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
    let initial_reg = default_regression_for_plan(
        PairingConsumerContractCheck::MalformedEncodingValueRefusal,
        spec.plan_params,
        Some(spec.slot),
        spec.case_seed,
        spec.initial_shrink_trace.clone(),
    );
    let mut best_err = match evaluate_malformed_slot_case(
        deps,
        params,
        &initial_reg,
        spec.slot,
        MalformedPair {
            bundle,
            sample,
            snapshot_bundle,
            snapshot_sample,
        },
    )
    .await
    {
        Ok(applied) => return Ok(applied),
        Err(err) => err,
    };
    if !spec.shrink_on_failure {
        return Err(best_err);
    }

    let mut trace = spec.initial_shrink_trace;
    let mut last_failed = true;
    while trace.len() < MAX_PAIRING_SHRINK_STEPS {
        let next = advance_malformed_slot_bundle_shrink(
            spec.plan_params,
            spec.slot,
            spec.case_seed,
            &trace,
            last_failed,
        )
        .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
        let Some(step) = next else {
            break;
        };
        trace.push(step.step_dir);
        let (snapshot_bundle, snapshot_sample) =
            materialize_malformed_slot_bundle(spec.plan_params, spec.slot, spec.case_seed, &trace)
                .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
        let cand_reg = PairingConsumerRegressionCase {
            shrink_trace: trace.clone(),
            ..initial_reg.clone()
        };
        match evaluate_malformed_slot_case(
            deps,
            params,
            &cand_reg,
            spec.slot,
            MalformedPair {
                bundle: step.bundle,
                sample: step.sample,
                snapshot_bundle,
                snapshot_sample,
            },
        )
        .await
        {
            Ok(_) => {
                last_failed = false;
            }
            Err(err) => {
                last_failed = true;
                best_err = err;
            }
        }
    }
    Err(best_err)
}

pub(super) async fn replay_consumer_regression(
    deps: &PairingStageCallDeps,
    params: &PairingStageConsumerContractParams,
    regression: &PairingConsumerRegressionCase,
) -> Result<(), Box<PairingStageConsumerContractError>> {
    match regression.check {
        PairingConsumerContractCheck::AcceptedRelatedSessionForms
        | PairingConsumerContractCheck::AtDeclaredBoundsAcceptance => {
            let observed_tier = VerifiedAdmissionSettlementTier::try_from_settlement_tier(
                regression.observed_settlement_tier,
            )
            .unwrap_or_else(|_| regression.plan_params.minimum_admission_tier());
            run_and_shrink_accepted_case(
                deps,
                params,
                AcceptedRunSpec {
                    check: regression.check,
                    plan_params: &regression.plan_params,
                    observed_tier,
                    explicit_session_nonce: regression.explicit_session_nonce,
                    minimum_unspent_session_nonce: regression.minimum_unspent_session_nonce,
                    case_seed: regression.case_seed,
                    initial_shrink_trace: regression.shrink_trace.clone(),
                    shrink_on_failure: false,
                },
            )
            .await
        }
        PairingConsumerContractCheck::MalformedEncodingValueRefusal => {
            let slot = regression
                .malformed_slot
                .unwrap_or(PairingMalformedProductSlot::Principal);
            let _ = run_and_shrink_malformed_slot_case(
                deps,
                params,
                MalformedRunSpec {
                    plan_params: &regression.plan_params,
                    slot,
                    case_seed: regression.case_seed,
                    initial_shrink_trace: regression.shrink_trace.clone(),
                    shrink_on_failure: false,
                },
            )
            .await?;
            Ok(())
        }
        PairingConsumerContractCheck::UnacceptedDescriptorRefusal => {
            let (mut payload, mut snap_payload) =
                build_standalone_pair_from_regression(regression)?;
            let _ = apply_unaccepted_descriptor_mutation(
                &regression.plan_params,
                UnacceptedDescriptorKind::LaunchStageHandshakeCommitment,
                &mut payload,
            )
            .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
            let _ = apply_unaccepted_descriptor_mutation(
                &regression.plan_params,
                UnacceptedDescriptorKind::LaunchStageHandshakeCommitment,
                &mut snap_payload,
            )
            .map_err(|detail| PairingStageConsumerContractError::GeneratorFailure { detail })?;
            let expected = expected_recovery_for_payload(snap_payload);
            verify_negative_call(deps, params, regression, payload, expected).await
        }
        PairingConsumerContractCheck::OutsideDeclaredBoundsRefusal => {
            let (mut payload, mut snap_payload) =
                build_standalone_pair_from_regression(regression)?;
            let _ = apply_outside_bound_mutation(
                &regression.plan_params,
                OutsideBoundKind::IncludedAdmissionTier,
                &mut payload,
            );
            let _ = apply_outside_bound_mutation(
                &regression.plan_params,
                OutsideBoundKind::IncludedAdmissionTier,
                &mut snap_payload,
            );
            let expected = expected_recovery_for_payload(snap_payload);
            verify_negative_call(deps, params, regression, payload, expected).await
        }
    }
}
