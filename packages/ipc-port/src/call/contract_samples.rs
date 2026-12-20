//! Deterministic synchronous `proptest` valid-sample and malformed-case materialization for [`super`] contract runners.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::declaration::{
    IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView, IpcIdentifier,
    IpcOperationIdentifier, IpcPresenceNonceFormDescriptor, PresenceNonceReceiptParams,
    PresenceNonceView, SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
    arb_ipc_frame_envelope_product_for_form, arb_malformed_ipc_control_principal_product,
    arb_malformed_ipc_frame_envelope_product, arb_malformed_single_use_presence_nonce,
    arb_single_use_presence_nonce_for_form,
};
use crate::port::{IpcInput, IpcPortParams};

use super::contract_fixtures::{
    CONTRACT_ISSUED_OFFSET_MILLIS, build_aligned_caller_principal, clone_optional_nonce_via_decode,
    compute_aligned_fingerprint, compute_nonce_window, derive_chacha_seed,
    installing_principal_for_form,
};
use super::interface::{IpcCallParams, IpcCallPayload, IpcContractViolation};
use super::interface_contract::{
    DrawnStrategyValueResult, DrawnTwinPairResult, MalformedCallCase, MalformedCallCasesResult,
    MaterializeSamplesParams, MaterializedCallSample, MaterializedCallSampleResult,
    MaterializedCallSamplesResult, SingleSampleParams, TwinValuePair,
};

fn ensure_non_zero_unique_bytes(bytes: &mut [u8], tag: u64) {
    let tag_bytes = tag.to_le_bytes();
    for (dest, src) in bytes.iter_mut().zip(tag_bytes.iter()) {
        *dest ^= *src;
    }
    if bytes.iter().all(|&b| b == 0_u8)
        && let Some(last) = bytes.last_mut()
    {
        *last = 1_u8;
    }
}

fn draw_strategy_value<S: Strategy>(
    member_id: IpcIdentifier,
    strategy: &S,
    rng: &mut TestRng,
) -> DrawnStrategyValueResult<S::Value> {
    let mut runner = TestRunner::new_with_rng(Config::default(), rng.clone());
    let value = strategy
        .new_tree(&mut runner)
        .map_err(|_| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::EmptyEncodedBytes,
        })?
        .current();
    *rng = runner.rng().clone();
    Ok(value)
}

fn draw_twin_strategy_values<S: Strategy>(
    member_id: IpcIdentifier,
    strategy: &S,
    rng: &mut TestRng,
) -> DrawnTwinPairResult<S::Value> {
    let snapshot = rng.clone();
    let mut runner_a = TestRunner::new_with_rng(Config::default(), snapshot.clone());
    let dispatched = strategy
        .new_tree(&mut runner_a)
        .map_err(|_| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::EmptyEncodedBytes,
        })?
        .current();
    let mut runner_b = TestRunner::new_with_rng(Config::default(), snapshot);
    let expected = strategy
        .new_tree(&mut runner_b)
        .map_err(|_| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::EmptyEncodedBytes,
        })?
        .current();
    *rng = runner_a.rng().clone();
    Ok(TwinValuePair {
        dispatched,
        expected,
    })
}

/// Synchronously materializes seeded valid samples using `proptest` and drops every `!Send` strategy and runner before returning `Send` values.
pub(super) fn materialize_seeded_samples(
    params: MaterializeSamplesParams<'_>,
) -> MaterializedCallSamplesResult {
    let member_id = params.member_id;
    let combo = params.combo;
    let accepted_forms = params.accepted_forms;
    let fixture = params.fixture;
    let admitted_ops: Vec<IpcOperationIdentifier> =
        accepted_forms.admitted_operations.iter().copied().collect();
    let seed_bytes = derive_chacha_seed(params.seed, params.combo_salt);
    let mut rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);
    let frame_strategy = arb_ipc_frame_envelope_product_for_form(combo.inbound_frame_form);
    let nonce_strategy = combo
        .presence_nonce_form
        .map(arb_single_use_presence_nonce_for_form);
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        ..
    } = combo.frame_bound;
    let header_width = if combo.inbound_frame_form.requires_idempotency_key() {
        IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES
    } else {
        IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES
    };
    let max_body_len = usize::try_from(max_inbound_frame_bytes)
        .map_err(|_| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?
        .saturating_sub(header_width);

    let mut samples = Vec::with_capacity(params.sample_count);
    for sample_idx in 0..params.sample_count {
        let sample_tag = params.combo_salt.wrapping_mul(1_009_u64).wrapping_add(
            u64::try_from(sample_idx)
                .unwrap_or(0_u64)
                .wrapping_add(1_u64),
        );
        let raw_frame = draw_strategy_value(member_id, &frame_strategy, &mut rng)?;
        let decoded_seed_frame = raw_frame
            .decode_receipt(IpcFrameEnvelopeReceiptParams {
                accepted_form: combo.inbound_frame_form,
            })
            .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;

        let op_idx = sample_idx
            .checked_rem(admitted_ops.len())
            .unwrap_or(0_usize);
        let operation = admitted_ops
            .get(op_idx)
            .copied()
            .ok_or(IpcContractViolation::NoAcceptedFormCombinations { member_id })?;

        let mut correlation_id = decoded_seed_frame.correlation_id;
        ensure_non_zero_unique_bytes(&mut correlation_id, sample_tag);
        let mut stage_digest = [0x4D_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        ensure_non_zero_unique_bytes(&mut stage_digest, sample_tag.wrapping_mul(37_u64));

        let (issued_at, presence_window) = match combo.presence_nonce_form {
            Some(IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                max_ttl_millis,
                ..
            }) => {
                let window = compute_nonce_window(
                    member_id,
                    fixture.observed_at_unix_millis,
                    max_ttl_millis,
                )?;
                (window.issued_at_unix_millis, Some(window))
            }
            None => {
                let issued = fixture
                    .observed_at_unix_millis
                    .saturating_sub(CONTRACT_ISSUED_OFFSET_MILLIS)
                    .max(MIN_ISSUED_AT_UNIX_MILLIS);
                (issued, None)
            }
        };

        let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id,
            stage_identity_digest: stage_digest,
            issued_at_unix_millis: issued_at,
        })
        .map_err(|err| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::IdempotencyPrimitive(err),
        })?;

        let frame_idempotency_key = if combo.inbound_frame_form.requires_idempotency_key() {
            Some(idempotency_key)
        } else {
            None
        };
        let mut payload_body = decoded_seed_frame.payload_body;
        payload_body.truncate(max_body_len);

        let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
            form_descriptor: combo.inbound_frame_form,
            view: IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Inbound,
                operation,
                correlation_id,
                idempotency_key: frame_idempotency_key,
                payload_body,
            },
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;

        let caller_principal = build_aligned_caller_principal(
            member_id,
            combo.caller_principal_form,
            combo.inbound_frame_form.authority_tier(),
            fixture,
        )?;
        let expected_principal = combo
            .caller_principal_form
            .principal_form()
            .map(|pf| installing_principal_for_form(fixture, pf));

        let (presence_nonce, expected_surface) = if let (
            Some(
                nonce_form @ IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                    principal_form,
                    allowed_surface,
                    ..
                },
            ),
            Some(strat),
            Some(window),
        ) = (
            combo.presence_nonce_form,
            nonce_strategy.as_ref(),
            presence_window,
        ) {
            let seed_nonce = draw_strategy_value(member_id, strat, &mut rng)?;
            let mut nonce_view = seed_nonce
                .decode_receipt(PresenceNonceReceiptParams {
                    accepted_form: nonce_form,
                })
                .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
            ensure_non_zero_unique_bytes(&mut nonce_view.nonce_bytes, sample_tag);
            let aligned_nonce =
                SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
                    form_descriptor: nonce_form,
                    view: PresenceNonceView {
                        operation,
                        correlation_id,
                        principal: installing_principal_for_form(fixture, principal_form),
                        allowed_surface,
                        issued_at_unix_millis: window.issued_at_unix_millis,
                        expires_at_unix_millis: window.expires_at_unix_millis,
                        nonce_bytes: nonce_view.nonce_bytes,
                    },
                })
                .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
            (Some(aligned_nonce), Some(allowed_surface))
        } else {
            (None, None)
        };

        let aligned_fp = compute_aligned_fingerprint(
            member_id,
            fixture,
            &inbound_frame,
            &caller_principal,
            presence_nonce.as_ref(),
        )?;

        let call_params = IpcCallParams {
            identifier: member_id,
            port_params: IpcPortParams {
                plan_params: combo.plan_params.clone(),
                authority_binding: combo.authority_binding.clone(),
                accepted_inbound_frame_forms: BTreeSet::from([combo.inbound_frame_form]),
                emitted_outbound_frame_forms: BTreeSet::from([
                    accepted_forms.emitted_outbound_frame_form
                ]),
            },
        };
        let call_payload = IpcCallPayload {
            idempotency_key,
            input_fingerprint: aligned_fp.input_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame,
                caller_principal,
                presence_nonce,
            },
        };
        samples.push(MaterializedCallSample {
            call_params,
            call_payload,
            expected_operation: operation,
            expected_correlation_id: correlation_id,
            expected_frame_idempotency_key: frame_idempotency_key,
            expected_principal,
            expected_surface,
            expected_nonce_digest: aligned_fp.nonce_digest,
        });
    }

    Ok(samples)
}

/// Synchronously materializes exactly one seeded valid sample for a consumer contract case.
pub(super) fn materialize_single_seeded_sample(
    params: SingleSampleParams<'_>,
) -> MaterializedCallSampleResult {
    let member_id = params.member_id;
    materialize_seeded_samples(MaterializeSamplesParams {
        member_id,
        combo: params.combo,
        accepted_forms: params.accepted_forms,
        fixture: params.fixture,
        seed: params.seed,
        sample_count: 1,
        combo_salt: params.combo_salt,
    })?
    .into_iter()
    .next()
    .ok_or(IpcContractViolation::NoAcceptedFormCombinations { member_id })
}

/// Synchronously materializes seeded malformed-encoding cases wrapped under accepted form descriptors alongside exact twin recovery baselines.
pub(super) fn materialize_malformed_cases(
    params: MaterializeSamplesParams<'_>,
) -> MalformedCallCasesResult {
    let member_id = params.member_id;
    let combo = params.combo;
    let accepted_forms = params.accepted_forms;
    let fixture = params.fixture;
    let base_samples = materialize_seeded_samples(MaterializeSamplesParams {
        member_id,
        combo,
        accepted_forms,
        fixture,
        seed: params.seed.wrapping_add(77_u64),
        sample_count: params.sample_count,
        combo_salt: params.combo_salt.wrapping_add(50_000_u64),
    })?;
    let seed_bytes = derive_chacha_seed(params.seed, params.combo_salt.wrapping_add(90_000_u64));
    let mut rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes);

    let bad_frame_strat = arb_malformed_ipc_frame_envelope_product(combo.inbound_frame_form);
    let bad_principal_strat =
        arb_malformed_ipc_control_principal_product(combo.caller_principal_form);
    let bad_nonce_strat = combo
        .presence_nonce_form
        .map(arb_malformed_single_use_presence_nonce);

    let mut cases = Vec::new();
    for (idx, base) in base_samples.into_iter().enumerate() {
        let idx_u64 = u64::try_from(idx).unwrap_or(0_u64);
        let bad_frame = draw_strategy_value(member_id, &bad_frame_strat, &mut rng)?;
        let twin_principal = build_aligned_caller_principal(
            member_id,
            combo.caller_principal_form,
            combo.inbound_frame_form.authority_tier(),
            fixture,
        )?;
        let twin_nonce = clone_optional_nonce_via_decode(
            member_id,
            base.call_payload.input.presence_nonce.as_ref(),
        )?;
        cases.push(MalformedCallCase {
            call_params: base.call_params.clone(),
            call_payload: IpcCallPayload {
                idempotency_key: base.call_payload.idempotency_key,
                input_fingerprint: base.call_payload.input_fingerprint,
                observed_at_unix_millis: base.call_payload.observed_at_unix_millis,
                input: IpcInput {
                    inbound_frame: bad_frame,
                    caller_principal: base.call_payload.input.caller_principal,
                    presence_nonce: base.call_payload.input.presence_nonce,
                },
            },
            expected_principal: twin_principal,
            expected_nonce: twin_nonce,
            fallback_operation: base.expected_operation,
        });

        let bad_principals = draw_twin_strategy_values(member_id, &bad_principal_strat, &mut rng)?;
        let valid_for_principal = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo,
            accepted_forms,
            fixture,
            seed: params.seed.wrapping_add(131_u64),
            combo_salt: params
                .combo_salt
                .wrapping_add(120_000_u64)
                .wrapping_add(idx_u64),
        })?;
        let twin_nonce_b = clone_optional_nonce_via_decode(
            member_id,
            valid_for_principal
                .call_payload
                .input
                .presence_nonce
                .as_ref(),
        )?;
        cases.push(MalformedCallCase {
            call_params: valid_for_principal.call_params,
            call_payload: IpcCallPayload {
                idempotency_key: valid_for_principal.call_payload.idempotency_key,
                input_fingerprint: valid_for_principal.call_payload.input_fingerprint,
                observed_at_unix_millis: valid_for_principal.call_payload.observed_at_unix_millis,
                input: IpcInput {
                    inbound_frame: valid_for_principal.call_payload.input.inbound_frame,
                    caller_principal: bad_principals.dispatched,
                    presence_nonce: valid_for_principal.call_payload.input.presence_nonce,
                },
            },
            expected_principal: bad_principals.expected,
            expected_nonce: twin_nonce_b,
            fallback_operation: valid_for_principal.expected_operation,
        });

        if let Some(ref nonce_strat) = bad_nonce_strat {
            let bad_nonces = draw_twin_strategy_values(member_id, nonce_strat, &mut rng)?;
            let valid_for_nonce = materialize_single_seeded_sample(SingleSampleParams {
                member_id,
                combo,
                accepted_forms,
                fixture,
                seed: params.seed.wrapping_add(199_u64),
                combo_salt: params
                    .combo_salt
                    .wrapping_add(180_000_u64)
                    .wrapping_add(idx_u64),
            })?;
            let twin_principal_c = build_aligned_caller_principal(
                member_id,
                combo.caller_principal_form,
                combo.inbound_frame_form.authority_tier(),
                fixture,
            )?;
            cases.push(MalformedCallCase {
                call_params: valid_for_nonce.call_params,
                call_payload: IpcCallPayload {
                    idempotency_key: valid_for_nonce.call_payload.idempotency_key,
                    input_fingerprint: valid_for_nonce.call_payload.input_fingerprint,
                    observed_at_unix_millis: valid_for_nonce.call_payload.observed_at_unix_millis,
                    input: IpcInput {
                        inbound_frame: valid_for_nonce.call_payload.input.inbound_frame,
                        caller_principal: valid_for_nonce.call_payload.input.caller_principal,
                        presence_nonce: Some(bad_nonces.dispatched),
                    },
                },
                expected_principal: twin_principal_c,
                expected_nonce: Some(bad_nonces.expected),
                fallback_operation: valid_for_nonce.expected_operation,
            });
        }
    }

    Ok(cases)
}
