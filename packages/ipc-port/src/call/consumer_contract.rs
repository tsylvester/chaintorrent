//! Reusable `test-support` consumer contract test runner (`run_ipc_consumer_contract`) over [`crate::acceptance`], [`crate::declaration`], and [`super::call_ipc`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, accept_ipc_forms,
};
use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcDeclarationError, IpcFrameBoundFormDescriptor,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcIdentifier, IpcMemberDeclaration,
    IpcPlanParameters, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH,
    MAX_PRE_PARSE_FRAME_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH,
    MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS, MIN_PRESENCE_NONCE_BYTES,
};
use crate::port::IpcInput;

use super::call_ipc;
use super::consumer_bounds::{check_live_bound_cutoffs, check_static_declared_bounds};
use super::consumer_malformed_checks::{
    assert_value_refusal_and_recovery, verify_malformed_call_cases,
    verify_persisted_regression_fixtures,
};
use super::consumer_runtime_checks::verify_runtime_value_refusals;
use super::contract_fixtures::{build_recovery_baseline, validate_contract_fixtures};
use super::contract_samples::{materialize_malformed_cases, materialize_single_seeded_sample};
use super::interface::{
    IpcCallDeps, IpcCallPayload, IpcConsumerContractFuture, IpcConsumerContractReport,
    IpcContractFixturePayload, IpcContractRunnerParams, IpcContractViolation,
};
use super::interface_contract::{
    AcceptedConsumerCombination, ContractCountResult, ContractUnitResult, MaterializeSamplesParams,
    PreparedConsumerPlan, PreparedConsumerPlanResult, RuntimeRefusalContext, SingleSampleParams,
};

fn prepare_consumer_plan(
    deps: &IpcCallDeps,
    params: &IpcContractRunnerParams,
    payload: &IpcContractFixturePayload,
) -> PreparedConsumerPlanResult {
    let validated = validate_contract_fixtures(deps, params, payload)?;
    let member_id = validated.member_id;
    let mut combinations = Vec::with_capacity(validated.combinations.len());
    let mut accepted_samples = Vec::with_capacity(validated.combinations.len());
    let mut malformed_cases = Vec::new();

    for (combo_idx, combo) in validated.combinations.into_iter().enumerate() {
        let accepted_forms =
            accept_ipc_forms(
                &IpcAcceptanceDeps,
                IpcAcceptanceParams {
                    selected_member: member_id,
                    declaration: params.declaration.clone(),
                    plan_params: combo.plan_params.clone(),
                },
                IpcAcceptancePayload {
                    inbound_frame_form: combo.inbound_frame_form,
                    caller_principal_form: combo.caller_principal_form,
                    presence_nonce_form: combo.presence_nonce_form,
                    presence_receipt_form: combo.presence_receipt_form,
                },
            )
            .map_err(|refusal| {
                IpcContractViolation::AcceptanceRefusedValidCombination { member_id, refusal }
            })?;

        let combo_salt = u64::try_from(combo_idx)
            .unwrap_or(0_u64)
            .saturating_add(101_u64);
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: &combo,
            accepted_forms: &accepted_forms,
            fixture: payload,
            seed: params.seed,
            combo_salt,
        })?;
        accepted_samples.push(sample);

        if combo_idx == 0 || combo.presence_nonce_form.is_some() {
            let mut combo_malformed = materialize_malformed_cases(MaterializeSamplesParams {
                member_id,
                combo: &combo,
                accepted_forms: &accepted_forms,
                fixture: payload,
                seed: params.seed,
                sample_count: params.sample_count_per_form,
                combo_salt,
            })?;
            malformed_cases.append(&mut combo_malformed);
        }

        combinations.push(AcceptedConsumerCombination {
            combination: combo,
            accepted_forms,
        });
    }

    Ok(PreparedConsumerPlan {
        member_id,
        combinations,
        accepted_samples,
        malformed_cases,
    })
}

fn find_unaccepted_frame_bound(
    declaration: &IpcMemberDeclaration,
    baseline: IpcFrameBoundFormDescriptor,
) -> IpcFrameBoundFormDescriptor {
    for delta in 1_u32..=128_u32 {
        let candidate_size = MIN_PRE_PARSE_FRAME_BYTES.saturating_add(delta);
        let candidate = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: candidate_size,
            max_outbound_frame_bytes: candidate_size,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        };
        if candidate != baseline && !declaration.accepted_frame_bounds().contains(&candidate) {
            return candidate;
        }
    }
    IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: MAX_INBOUND_QUEUE_DEPTH,
    }
}

fn find_unaccepted_principal_form(
    declaration: &IpcMemberDeclaration,
) -> IpcControlPrincipalFormDescriptor {
    for len in MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES {
        for pf in [
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ] {
            for escalate in [false, true] {
                let candidate = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form: pf,
                    token_secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: len,
                    },
                    allows_local_presence_escalation: escalate,
                };
                if !declaration.accepted_principal_forms().contains(&candidate) {
                    return candidate;
                }
            }
        }
    }
    IpcControlPrincipalFormDescriptor::PackageCallerOnly
}

fn opposite_principal_form(form: PrincipalIdFormDescriptor) -> PrincipalIdFormDescriptor {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
    }
}

fn opposite_surface(surface: IpcPresenceConfirmationSurface) -> IpcPresenceConfirmationSurface {
    match surface {
        IpcPresenceConfirmationSurface::DaemonDesktopDialog => {
            IpcPresenceConfirmationSurface::PlatformNativePrompt
        }
        IpcPresenceConfirmationSurface::PlatformNativePrompt => {
            IpcPresenceConfirmationSurface::DaemonDesktopDialog
        }
    }
}

fn assert_acceptance_refuses(
    declaration: &IpcMemberDeclaration,
    member_id: IpcIdentifier,
    plan_params: &IpcPlanParameters,
    payload: IpcAcceptancePayload,
) -> ContractUnitResult {
    if accept_ipc_forms(
        &IpcAcceptanceDeps,
        IpcAcceptanceParams {
            selected_member: member_id,
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
        },
        payload,
    )
    .is_ok()
    {
        return Err(IpcContractViolation::AcceptanceAdmittedInvalidCombination { member_id });
    }
    Ok(())
}

fn increment_verified(member_id: IpcIdentifier, current: usize) -> ContractCountResult {
    current
        .checked_add(1)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })
}

fn check_acceptance_unaccepted_descriptors(
    declaration: &IpcMemberDeclaration,
    member_id: IpcIdentifier,
    combinations: &[AcceptedConsumerCombination],
) -> ContractCountResult {
    let mut verified: usize = 0;
    let Some(first_entry) = combinations.first() else {
        return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
    };
    let first_combo = &first_entry.combination;

    // 1. Outbound direction in InboundFrame slot.
    let outbound_in_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: first_combo.frame_bound,
        authority_tier: first_combo.inbound_frame_form.authority_tier(),
        requires_idempotency_key: first_combo.inbound_frame_form.requires_idempotency_key(),
    };
    assert_acceptance_refuses(
        declaration,
        member_id,
        &first_combo.plan_params,
        IpcAcceptancePayload {
            inbound_frame_form: outbound_in_inbound,
            caller_principal_form: first_combo.caller_principal_form,
            presence_nonce_form: first_combo.presence_nonce_form,
            presence_receipt_form: first_combo.presence_receipt_form,
        },
    )?;
    verified = increment_verified(member_id, verified)?;

    // 2. Unaccepted frame bound on inbound frame.
    let unaccepted_bound = find_unaccepted_frame_bound(declaration, first_combo.frame_bound);
    let mismatched_bound_inbound = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: unaccepted_bound,
        authority_tier: first_combo.inbound_frame_form.authority_tier(),
        requires_idempotency_key: first_combo.inbound_frame_form.requires_idempotency_key(),
    };
    assert_acceptance_refuses(
        declaration,
        member_id,
        &first_combo.plan_params,
        IpcAcceptancePayload {
            inbound_frame_form: mismatched_bound_inbound,
            caller_principal_form: first_combo.caller_principal_form,
            presence_nonce_form: first_combo.presence_nonce_form,
            presence_receipt_form: first_combo.presence_receipt_form,
        },
    )?;
    verified = increment_verified(member_id, verified)?;

    // 3. Unaccepted caller principal form.
    let unaccepted_principal = find_unaccepted_principal_form(declaration);
    if !declaration
        .accepted_principal_forms()
        .contains(&unaccepted_principal)
    {
        assert_acceptance_refuses(
            declaration,
            member_id,
            &first_combo.plan_params,
            IpcAcceptancePayload {
                inbound_frame_form: first_combo.inbound_frame_form,
                caller_principal_form: unaccepted_principal,
                presence_nonce_form: first_combo.presence_nonce_form,
                presence_receipt_form: first_combo.presence_receipt_form,
            },
        )?;
        verified = increment_verified(member_id, verified)?;
    }

    // 4. Unexpected presence slot on non-presence tier.
    if let Some(non_presence_entry) = combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_none())
    {
        let non_presence_combo = &non_presence_entry.combination;
        let unexpected_nonce = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        };
        assert_acceptance_refuses(
            declaration,
            member_id,
            &non_presence_combo.plan_params,
            IpcAcceptancePayload {
                inbound_frame_form: non_presence_combo.inbound_frame_form,
                caller_principal_form: non_presence_combo.caller_principal_form,
                presence_nonce_form: Some(unexpected_nonce),
                presence_receipt_form: None,
            },
        )?;
        verified = increment_verified(member_id, verified)?;
    }

    // 5. Missing presence slots and cross-slot principal/surface disagreement on presence tier.
    if let Some(presence_entry) = combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_some())
        && let (
            Some(IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                nonce_byte_length,
                max_ttl_millis,
                principal_form,
                allowed_surface,
            }),
            Some(receipt_form),
        ) = (
            presence_entry.combination.presence_nonce_form,
            presence_entry.combination.presence_receipt_form,
        )
    {
        let presence_combo = &presence_entry.combination;
        let invalid_payloads = [
            IpcAcceptancePayload {
                inbound_frame_form: presence_combo.inbound_frame_form,
                caller_principal_form: presence_combo.caller_principal_form,
                presence_nonce_form: None,
                presence_receipt_form: Some(receipt_form),
            },
            IpcAcceptancePayload {
                inbound_frame_form: presence_combo.inbound_frame_form,
                caller_principal_form: presence_combo.caller_principal_form,
                presence_nonce_form: presence_combo.presence_nonce_form,
                presence_receipt_form: None,
            },
            IpcAcceptancePayload {
                inbound_frame_form: presence_combo.inbound_frame_form,
                caller_principal_form: presence_combo.caller_principal_form,
                presence_nonce_form: Some(
                    IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                        nonce_byte_length,
                        max_ttl_millis,
                        principal_form: opposite_principal_form(principal_form),
                        allowed_surface,
                    },
                ),
                presence_receipt_form: Some(receipt_form),
            },
            IpcAcceptancePayload {
                inbound_frame_form: presence_combo.inbound_frame_form,
                caller_principal_form: presence_combo.caller_principal_form,
                presence_nonce_form: presence_combo.presence_nonce_form,
                presence_receipt_form: Some(
                    IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
                        principal_form,
                        confirmation_surface: opposite_surface(allowed_surface),
                    },
                ),
            },
        ];
        for bad_payload in invalid_payloads {
            assert_acceptance_refuses(
                declaration,
                member_id,
                &presence_combo.plan_params,
                bad_payload,
            )?;
            verified = increment_verified(member_id, verified)?;
        }
    }

    Ok(verified)
}

struct UnacceptedCallDescriptorCase<'a> {
    seed: u64,
    combo_salt: u64,
    frame_form: IpcFrameEnvelopeFormDescriptor,
    direction: IpcFrameDirection,
    body: &'a [u8],
}

async fn check_call_unaccepted_descriptors(
    deps: &IpcCallDeps,
    declaration: &IpcMemberDeclaration,
    member_id: IpcIdentifier,
    fixture: &IpcContractFixturePayload,
    seed: u64,
    combinations: &[AcceptedConsumerCombination],
) -> ContractCountResult {
    let mut verified: usize = 0;
    let Some(first_entry) = combinations.first() else {
        return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
    };
    let first_combo = &first_entry.combination;
    let first_accepted = &first_entry.accepted_forms;

    let bad_bound = find_unaccepted_frame_bound(declaration, first_combo.frame_bound);
    let bad_inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bad_bound,
        authority_tier: first_combo.inbound_frame_form.authority_tier(),
        requires_idempotency_key: first_combo.inbound_frame_form.requires_idempotency_key(),
    };
    let unaccepted_cases = [
        UnacceptedCallDescriptorCase {
            seed: seed.wrapping_add(211_u64),
            combo_salt: 20_001_u64,
            frame_form: first_accepted.emitted_outbound_frame_form,
            direction: IpcFrameDirection::Outbound,
            body: b"wrong-dir",
        },
        UnacceptedCallDescriptorCase {
            seed: seed.wrapping_add(223_u64),
            combo_salt: 20_002_u64,
            frame_form: bad_inbound_form,
            direction: IpcFrameDirection::Inbound,
            body: b"bad-bound",
        },
    ];

    for case in unaccepted_cases {
        let sample = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: first_combo,
            accepted_forms: first_accepted,
            fixture,
            seed: case.seed,
            combo_salt: case.combo_salt,
        })?;
        let bad_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
            form_descriptor: case.frame_form,
            view: IpcFrameEnvelopeView {
                direction: case.direction,
                operation: sample.expected_operation,
                correlation_id: sample.expected_correlation_id,
                idempotency_key: sample.expected_frame_idempotency_key,
                payload_body: case.body.to_vec(),
            },
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
        let baseline = build_recovery_baseline(
            member_id,
            first_combo,
            fixture,
            sample.call_payload.input.presence_nonce.as_ref(),
        )?;
        let result = call_ipc(
            deps,
            sample.call_params,
            IpcCallPayload {
                idempotency_key: sample.call_payload.idempotency_key,
                input_fingerprint: sample.call_payload.input_fingerprint,
                observed_at_unix_millis: fixture.observed_at_unix_millis,
                input: IpcInput {
                    inbound_frame: bad_frame,
                    caller_principal: sample.call_payload.input.caller_principal,
                    presence_nonce: sample.call_payload.input.presence_nonce,
                },
            },
        )
        .await;
        assert_value_refusal_and_recovery(
            member_id,
            sample.expected_operation,
            result,
            &baseline.expected_principal,
            baseline.expected_nonce.as_ref(),
        )?;
        verified = increment_verified(member_id, verified)?;
    }

    Ok(verified)
}

/// Reusable `test-support` consumer contract runner verifying accepted relational cases, unaccepted descriptor refusals, exact bound checks, persisted minimal regressions, seeded malformed encodings, and runtime value refusals with intact move-only recovery (`XA-01`, `XA-02`, `XA-09`).
#[must_use]
pub fn run_ipc_consumer_contract<'a>(
    deps: &'a IpcCallDeps,
    params: IpcContractRunnerParams,
    payload: IpcContractFixturePayload,
) -> IpcConsumerContractFuture<'a> {
    let prepared_result = prepare_consumer_plan(deps, &params, &payload);
    Box::pin(async move {
        let plan = prepared_result?;
        let member_id = plan.member_id;

        // Phase 1: Accepted relational input combinations.
        let mut verified_accepted_cases: usize = 0;
        for sample in plan.accepted_samples {
            let _ = call_ipc(deps, sample.call_params, sample.call_payload)
                .await
                .map_err(|source| IpcContractViolation::CallRejectedAcceptedInput {
                    member_id,
                    source: Box::new(source),
                })?;
            verified_accepted_cases = increment_verified(member_id, verified_accepted_cases)?;
        }

        // Phase 2: Unaccepted closed form descriptors and cross-slot refusals.
        let acc_refusals = check_acceptance_unaccepted_descriptors(
            &params.declaration,
            member_id,
            &plan.combinations,
        )?;
        let call_refusals = check_call_unaccepted_descriptors(
            deps,
            &params.declaration,
            member_id,
            &payload,
            params.seed,
            &plan.combinations,
        )
        .await?;
        let verified_unaccepted_descriptor_refusals = acc_refusals
            .checked_add(call_refusals)
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;

        // Phase 3: Exact declared bound checks (static + live cutoffs).
        let Some(first_entry) = plan.combinations.first() else {
            return Err(IpcContractViolation::NoAcceptedFormCombinations { member_id });
        };
        let static_bounds = check_static_declared_bounds(member_id, &first_entry.combination)?;
        let live_bounds =
            check_live_bound_cutoffs(deps, member_id, &payload, params.seed, &plan.combinations)
                .await?;
        let verified_bound_checks =
            static_bounds
                .checked_add(live_bounds)
                .ok_or(IpcContractViolation::SampleEncoding {
                    member_id,
                    source: IpcDeclarationError::ArithmeticOverflow,
                })?;

        // Phase 4: Persisted minimal regression fixtures ahead of seeded malformed encodings and runtime value refusals with recovery.
        let presence_combo = plan
            .combinations
            .iter()
            .find(|entry| entry.combination.presence_nonce_form.is_some())
            .map(|entry| &entry.combination);
        let regression_count = verify_persisted_regression_fixtures(
            member_id,
            &first_entry.combination,
            presence_combo,
        )?;
        let malformed_count =
            verify_malformed_call_cases(deps, member_id, plan.malformed_cases).await?;
        let runtime_count = verify_runtime_value_refusals(RuntimeRefusalContext {
            deps,
            member_id,
            fixture: &payload,
            seed: params.seed,
            combinations: &plan.combinations,
        })
        .await?;
        let verified_value_refusals_with_recovery = regression_count
            .checked_add(malformed_count)
            .and_then(|n| n.checked_add(runtime_count))
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;

        Ok(IpcConsumerContractReport {
            member_id,
            verified_accepted_cases,
            verified_unaccepted_descriptor_refusals,
            verified_bound_checks,
            verified_value_refusals_with_recovery,
        })
    })
}
