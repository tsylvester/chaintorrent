//! Reusable `test-support` consumer contract runner [`run_redirect_consumer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::arb_malformed_principal_id;
use protocol_products::merkle_commitment::arb_malformed_merkle_root_product;

use crate::acceptance::{RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect};
use crate::declaration::{
    RedirectConsentSlotForm, RedirectInputSlotForms, RedirectLoopbackPort, RedirectOperationKind,
    RedirectPresenceNonceLength, RedirectScopeForm,
};

use super::call_impl::call_redirect;
use super::contract_consumer_malformed::{
    MalformedMerkleBatch, MalformedPrincipalBatch, probe_cross_slot_and_scope_refusals,
    probe_malformed_merkle_batch, probe_malformed_principal_batch,
};
use super::contract_consumer_probes::{
    ConsumerRunState, probe_out_of_bounds_nonces, probe_unaccepted_descriptors,
};
use super::contract_core::{
    DEFAULT_LOOPBACK_PORT_U16, FreshPayloadSpec, boundary_loopback_ports, boundary_nonce_lengths,
    build_fresh_payload, build_plan_params, enumerate_accepted_scope_forms,
    generate_seeded_samples, increment_verified, isolated_call_deps, loopback_port,
    next_execution_key, violation,
};
use super::interface::RedirectCallParams;
use super::interface_contract::{
    RedirectContractCheck, RedirectContractRegressionCase, RedirectContractRunnerDeps,
    RedirectContractRunnerFuture, RedirectContractRunnerParams, RedirectContractRunnerPayload,
    RedirectContractSuccessReturn, RedirectContractViolation,
};

const STREAM_MALFORMED_PRINCIPAL: u64 = 0x434F_4E53_0001_u64;
const STREAM_MALFORMED_MERKLE: u64 = 0x434F_4E53_0002_u64;
const STREAM_REGRESSION_MALFORMED_PRINCIPAL: u64 = 0x434F_4E53_0003_u64;
const STREAM_REGRESSION_MALFORMED_MERKLE: u64 = 0x434F_4E53_0004_u64;

struct PrebuiltConsumerPlan {
    base_form: RedirectScopeForm,
    accepted_forms: Vec<RedirectScopeForm>,
    default_port: RedirectLoopbackPort,
    boundary_ports: [RedirectLoopbackPort; 2],
    nonce_bounds: Vec<RedirectPresenceNonceLength>,
    regression_cases: Vec<RedirectContractRegressionCase>,
    regression_principal_batches: Vec<MalformedPrincipalBatch>,
    regression_merkle_batches: Vec<MalformedMerkleBatch>,
    principal_batches: Vec<MalformedPrincipalBatch>,
    merkle_batches: Vec<MalformedMerkleBatch>,
}

async fn verify_accepted_bound_case(
    state: &mut ConsumerRunState<'_>,
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
    nonce_length: RedirectPresenceNonceLength,
    fill_byte: u8,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::PresenceNonceExactBounds;
    let member = state.declaration.identifier();
    let plan_params = build_plan_params(
        state.declaration,
        RedirectOperationKind::BackupAndApply,
        scope_form,
        port,
    );
    let consent_form = RedirectConsentSlotForm::PresenceConfirmed { nonce_length };
    let expected_forms = accept_redirect(
        &RedirectAcceptanceDeps,
        RedirectAcceptanceParams {
            declaration: state.declaration,
            plan_params,
            execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        },
        RedirectInputSlotForms {
            scope_target: scope_form,
            consent_nonce: consent_form,
            prior_snapshot: None,
        },
    )
    .map_err(|refusal| {
        violation(
            check,
            member,
            format!("accept_redirect refused accepted consumer bound case: {refusal}"),
        )
    })?;
    let call_deps = isolated_call_deps(state.deps, member);
    let key = next_execution_key(
        state.seed,
        state.key_counter,
        ExecutionIdempotencyScopeKind::StageExecution,
        check,
        member,
    )?;
    let payload = build_fresh_payload(
        FreshPayloadSpec {
            scope_form,
            port,
            key,
            consent_form,
            prior_snapshot: None,
            fill_byte,
            sampled: None,
        },
        check,
        member,
    )?;
    let output = call_redirect(
        &call_deps,
        RedirectCallParams {
            identifier: member,
            plan_params,
        },
        payload,
    )
    .await
    .map_err(|err| {
        violation(
            check,
            member,
            format!(
                "accepted bound case (port={}, nonce_bytes={}) failed: {err}",
                port.get(),
                nonce_length.get()
            ),
        )
    })?;
    let _ = output.verify_receipt(&expected_forms).map_err(|err| {
        violation(
            check,
            member,
            format!("accepted bound case output failed verify_receipt: {err}"),
        )
    })?;
    increment_verified(state.cases_verified, check, member)
}

/// Runs the reusable consumer contract over `params.declaration` via [`super::call_redirect`], generating deterministic seeded `proptest` batches synchronously before `.await` (`SI-07`, `IC-06`).
pub fn run_redirect_consumer_contract<'a>(
    deps: &'a RedirectContractRunnerDeps,
    params: RedirectContractRunnerParams<'a>,
    payload: RedirectContractRunnerPayload,
) -> RedirectContractRunnerFuture<'a> {
    let declaration = params.declaration;
    let member = declaration.identifier();
    let sample_count = params.sample_count.max(1);

    let prebuilt: Result<PrebuiltConsumerPlan, RedirectContractViolation> = (|| {
        let accepted_forms = enumerate_accepted_scope_forms(declaration);
        let Some(&base_form) = accepted_forms
            .iter()
            .find(|form| form.scoped_binding.directory_root_form().is_some())
            .or_else(|| accepted_forms.first())
        else {
            return Err(violation(
                RedirectContractCheck::PresenceNonceExactBounds,
                member,
                "declaration yielded zero accepted scope forms".to_owned(),
            ));
        };
        let default_port = loopback_port(
            DEFAULT_LOOPBACK_PORT_U16,
            RedirectContractCheck::PresenceNonceExactBounds,
            member,
        )?;
        let boundary_ports =
            boundary_loopback_ports(RedirectContractCheck::PresenceNonceExactBounds, member)?;
        let nonce_bounds = boundary_nonce_lengths(declaration);

        let mut regression_principal_batches = Vec::new();
        let mut regression_merkle_batches = Vec::new();
        for (idx, case) in payload.regression_cases.iter().enumerate() {
            let tag_offset = u64::try_from(idx).unwrap_or(0);
            let p_tag = STREAM_REGRESSION_MALFORMED_PRINCIPAL.wrapping_add(tag_offset);
            let samples = generate_seeded_samples(
                case.seed,
                p_tag,
                1,
                RedirectContractCheck::MalformedProductValueRefusal,
                member,
                || arb_malformed_principal_id(base_form.principal_form),
            )?;
            regression_principal_batches.push(MalformedPrincipalBatch {
                scope_form: base_form,
                stream_tag: p_tag,
                seed: case.seed,
                samples,
            });
            if let Some(dir_root_form) = base_form.scoped_binding.directory_root_form() {
                let m_tag = STREAM_REGRESSION_MALFORMED_MERKLE.wrapping_add(tag_offset);
                let target_form = dir_root_form.into_merkle_root_form();
                let merkle_samples = generate_seeded_samples(
                    case.seed,
                    m_tag,
                    1,
                    RedirectContractCheck::MalformedProductValueRefusal,
                    member,
                    || arb_malformed_merkle_root_product(target_form),
                )?;
                regression_merkle_batches.push(MalformedMerkleBatch {
                    scope_form: base_form,
                    dir_root_form,
                    stream_tag: m_tag,
                    seed: case.seed,
                    samples: merkle_samples,
                });
            }
        }

        let mut principal_batches = Vec::new();
        for (idx, &principal_form) in declaration.accepted_principal_forms().iter().enumerate() {
            let scope_form = RedirectScopeForm {
                principal_form,
                ..base_form
            };
            let stream_tag =
                STREAM_MALFORMED_PRINCIPAL.wrapping_add(u64::try_from(idx).unwrap_or(0));
            let samples = generate_seeded_samples(
                params.seed,
                stream_tag,
                sample_count,
                RedirectContractCheck::MalformedProductValueRefusal,
                member,
                || arb_malformed_principal_id(principal_form),
            )?;
            principal_batches.push(MalformedPrincipalBatch {
                scope_form,
                stream_tag,
                seed: params.seed,
                samples,
            });
        }

        let mut merkle_batches = Vec::new();
        for (idx, &form) in accepted_forms
            .iter()
            .filter(|f| f.scoped_binding.directory_root_form().is_some())
            .take(4)
            .enumerate()
        {
            if let Some(dir_root_form) = form.scoped_binding.directory_root_form() {
                let stream_tag =
                    STREAM_MALFORMED_MERKLE.wrapping_add(u64::try_from(idx).unwrap_or(0));
                let target_form = dir_root_form.into_merkle_root_form();
                let samples = generate_seeded_samples(
                    params.seed,
                    stream_tag,
                    sample_count,
                    RedirectContractCheck::MalformedProductValueRefusal,
                    member,
                    || arb_malformed_merkle_root_product(target_form),
                )?;
                merkle_batches.push(MalformedMerkleBatch {
                    scope_form: form,
                    dir_root_form,
                    stream_tag,
                    seed: params.seed,
                    samples,
                });
            }
        }

        Ok(PrebuiltConsumerPlan {
            base_form,
            accepted_forms,
            default_port,
            boundary_ports,
            nonce_bounds,
            regression_cases: payload.regression_cases,
            regression_principal_batches,
            regression_merkle_batches,
            principal_batches,
            merkle_batches,
        })
    })();

    Box::pin(async move {
        let plan = prebuilt?;
        let mut key_counter: u64 = 1;
        let mut cases_verified: usize = 0;

        // 1. Replay persisted regression cases ahead of boundary and seeded probes.
        for (idx, case) in plan.regression_cases.iter().enumerate() {
            let mut reg_state = ConsumerRunState {
                deps,
                declaration,
                seed: case.seed,
                key_counter: &mut key_counter,
                cases_verified: &mut cases_verified,
            };
            match case.check {
                RedirectContractCheck::PresenceNonceExactBounds
                | RedirectContractCheck::AcceptedFormComputation
                | RedirectContractCheck::ForwardApplyEmission
                | RedirectContractCheck::ProvisionalCompensateEmission
                | RedirectContractCheck::FinalizerAndRevertEmission
                | RedirectContractCheck::ResumeByKeyReplay => {
                    verify_accepted_bound_case(
                        &mut reg_state,
                        plan.base_form,
                        plan.default_port,
                        declaration.min_presence_nonce_bytes(),
                        0x19_u8,
                    )
                    .await?;
                }
                RedirectContractCheck::UnacceptedDescriptorRefusal => {
                    probe_unaccepted_descriptors(&mut reg_state, plan.base_form, plan.default_port)
                        .await?;
                }
                RedirectContractCheck::PresenceNonceOutOfBoundsRefusal => {
                    probe_out_of_bounds_nonces(&mut reg_state, plan.base_form, plan.default_port)
                        .await?;
                }
                RedirectContractCheck::CrossSlotAndScopeRefusal
                | RedirectContractCheck::SingleUsePreEffectRecovery => {
                    probe_cross_slot_and_scope_refusals(
                        &mut reg_state,
                        plan.base_form,
                        plan.default_port,
                    )
                    .await?;
                }
                RedirectContractCheck::MalformedProductValueRefusal => {
                    if let Some(batch) = plan.regression_principal_batches.get(idx) {
                        let cloned = MalformedPrincipalBatch {
                            scope_form: batch.scope_form,
                            stream_tag: batch.stream_tag,
                            seed: batch.seed,
                            samples: batch.samples.clone(),
                        };
                        probe_malformed_principal_batch(&mut reg_state, cloned, plan.default_port)
                            .await?;
                    }
                    if let Some(batch) = plan.regression_merkle_batches.get(idx) {
                        let cloned = MalformedMerkleBatch {
                            scope_form: batch.scope_form,
                            dir_root_form: batch.dir_root_form,
                            stream_tag: batch.stream_tag,
                            seed: batch.seed,
                            samples: batch.samples.clone(),
                        };
                        probe_malformed_merkle_batch(&mut reg_state, cloned, plan.default_port)
                            .await?;
                    }
                }
            }
        }

        let mut state = ConsumerRunState {
            deps,
            declaration,
            seed: params.seed,
            key_counter: &mut key_counter,
            cases_verified: &mut cases_verified,
        };

        // 2. Accepted multi-slot combinations and exact declared bounds.
        for (idx, &scope_form) in plan.accepted_forms.iter().enumerate() {
            let fill =
                u8::try_from(idx.checked_rem(254).unwrap_or(0).saturating_add(1)).unwrap_or(1_u8);
            verify_accepted_bound_case(
                &mut state,
                scope_form,
                plan.default_port,
                declaration.min_presence_nonce_bytes(),
                fill,
            )
            .await?;
        }
        for port in plan.boundary_ports {
            for &nonce_length in &plan.nonce_bounds {
                verify_accepted_bound_case(&mut state, plan.base_form, port, nonce_length, 0x1D_u8)
                    .await?;
            }
        }

        // 3. Unaccepted closed descriptor variants (plus non-present Merkle forms & secret/non-presence single-use wrappers).
        probe_unaccepted_descriptors(&mut state, plan.base_form, plan.default_port).await?;

        // 4. Out-of-bounds presence-confirmation nonce lengths (min - 1, max + 1).
        probe_out_of_bounds_nonces(&mut state, plan.base_form, plan.default_port).await?;

        // 5. Cross-slot, consent-operation, prior-snapshot, loopback-port, and execution-scope refusals.
        probe_cross_slot_and_scope_refusals(&mut state, plan.base_form, plan.default_port).await?;

        // 6. Shrinking malformed PrincipalId and MerkleRootProduct encodings.
        for batch in plan.principal_batches {
            probe_malformed_principal_batch(&mut state, batch, plan.default_port).await?;
        }
        for batch in plan.merkle_batches {
            probe_malformed_merkle_batch(&mut state, batch, plan.default_port).await?;
        }

        Ok(RedirectContractSuccessReturn { cases_verified })
    })
}
