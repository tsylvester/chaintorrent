//! Interactive `XA-02` presence-nonce runtime value-refusal and recovery checks (cases 7–11) for [`super::consumer_runtime_checks`].

use boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;

use crate::declaration::{
    IpcDeclarationError, IpcIdentifier, IpcOperationIdentifier, IpcPresenceNonceFormDescriptor,
    PresenceNonceReceiptParams, PresenceNonceView, SingleUsePresenceNonce,
    SingleUsePresenceNonceConstructorParams,
};
use crate::port::IpcInput;

use super::call_ipc;
use super::consumer_malformed_checks::assert_value_refusal_and_recovery;
use super::contract_fixtures::{
    build_aligned_caller_principal, clone_nonce_via_decode, compute_aligned_fingerprint,
    compute_nonce_window, installing_principal_for_form,
};
use super::contract_samples::materialize_single_seeded_sample;
use super::interface::{IpcCallPayload, IpcContractViolation};
use super::interface_contract::{
    ContractCountResult, DrawnTwinPairResult, RuntimeRefusalContext, SingleSampleParams,
    TwinValuePair,
};

fn build_twin_presence_nonces(
    member_id: IpcIdentifier,
    form_descriptor: IpcPresenceNonceFormDescriptor,
    view: PresenceNonceView,
) -> DrawnTwinPairResult<SingleUsePresenceNonce> {
    let dispatched = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
        form_descriptor,
        view: view.clone(),
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    let expected = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    Ok(TwinValuePair {
        dispatched,
        expected,
    })
}

pub(super) async fn verify_presence_runtime_value_refusals(
    ctx: &RuntimeRefusalContext<'_>,
) -> ContractCountResult {
    let member_id = ctx.member_id;
    let fixture = ctx.fixture;
    let mut verified: usize = 0;

    let Some(presence_entry) = ctx
        .combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_some())
    else {
        return Ok(0);
    };
    let presence_combo = &presence_entry.combination;
    let presence_accepted = &presence_entry.accepted_forms;
    let Some(
        nonce_form @ IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            principal_form,
            allowed_surface,
        },
    ) = presence_combo.presence_nonce_form
    else {
        return Ok(0);
    };

    // 7. Missing SingleUsePresenceNonce on presence-required operation.
    let sample_missing = materialize_single_seeded_sample(SingleSampleParams {
        member_id,
        combo: presence_combo,
        accepted_forms: presence_accepted,
        fixture,
        seed: ctx.seed.wrapping_add(347_u64),
        combo_salt: 30_008_u64,
    })?;
    let twin_p_missing = build_aligned_caller_principal(
        member_id,
        presence_combo.caller_principal_form,
        presence_combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let res_missing = call_ipc(
        ctx.deps,
        sample_missing.call_params,
        IpcCallPayload {
            idempotency_key: sample_missing.call_payload.idempotency_key,
            input_fingerprint: sample_missing.call_payload.input_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: sample_missing.call_payload.input.inbound_frame,
                caller_principal: sample_missing.call_payload.input.caller_principal,
                presence_nonce: None,
            },
        },
    )
    .await;
    assert_value_refusal_and_recovery(
        member_id,
        sample_missing.expected_operation,
        res_missing,
        &twin_p_missing,
        None,
    )?;
    verified = verified
        .checked_add(1)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?;

    // 8. Unexpected SingleUsePresenceNonce on non-presence operation.
    if let Some(non_presence_entry) = ctx
        .combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_none())
    {
        let non_presence_combo = &non_presence_entry.combination;
        let sample_non = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: non_presence_combo,
            accepted_forms: &non_presence_entry.accepted_forms,
            fixture,
            seed: ctx.seed.wrapping_add(349_u64),
            combo_salt: 30_009_u64,
        })?;
        let window =
            compute_nonce_window(member_id, fixture.observed_at_unix_millis, max_ttl_millis)?;
        let unexpected = build_twin_presence_nonces(
            member_id,
            nonce_form,
            PresenceNonceView {
                operation: IpcOperationIdentifier::IdentityCreate,
                correlation_id: sample_non.expected_correlation_id,
                principal: installing_principal_for_form(fixture, principal_form),
                allowed_surface,
                issued_at_unix_millis: window.issued_at_unix_millis,
                expires_at_unix_millis: window.expires_at_unix_millis,
                nonce_bytes: vec![0x6B_u8; nonce_byte_length],
            },
        )?;
        let twin_p_non = build_aligned_caller_principal(
            member_id,
            non_presence_combo.caller_principal_form,
            non_presence_combo.inbound_frame_form.authority_tier(),
            fixture,
        )?;
        let res_unexpected = call_ipc(
            ctx.deps,
            sample_non.call_params,
            IpcCallPayload {
                idempotency_key: sample_non.call_payload.idempotency_key,
                input_fingerprint: sample_non.call_payload.input_fingerprint,
                observed_at_unix_millis: fixture.observed_at_unix_millis,
                input: IpcInput {
                    inbound_frame: sample_non.call_payload.input.inbound_frame,
                    caller_principal: sample_non.call_payload.input.caller_principal,
                    presence_nonce: Some(unexpected.dispatched),
                },
            },
        )
        .await;
        assert_value_refusal_and_recovery(
            member_id,
            sample_non.expected_operation,
            res_unexpected,
            &twin_p_non,
            Some(&unexpected.expected),
        )?;
        verified = verified
            .checked_add(1)
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;
    }

    // 9. Mismatched SingleUsePresenceNonce correlation_id binding.
    let sample_bind = materialize_single_seeded_sample(SingleSampleParams {
        member_id,
        combo: presence_combo,
        accepted_forms: presence_accepted,
        fixture,
        seed: ctx.seed.wrapping_add(353_u64),
        combo_salt: 30_010_u64,
    })?;
    let mut wrong_corr = sample_bind.expected_correlation_id;
    wrong_corr[0] ^= 0xFF_u8;
    if wrong_corr == [0_u8; CORRELATION_ID_BYTE_LENGTH] {
        wrong_corr[0] = 1_u8;
    }
    let window = compute_nonce_window(member_id, fixture.observed_at_unix_millis, max_ttl_millis)?;
    let bad_bind = build_twin_presence_nonces(
        member_id,
        nonce_form,
        PresenceNonceView {
            operation: sample_bind.expected_operation,
            correlation_id: wrong_corr,
            principal: installing_principal_for_form(fixture, principal_form),
            allowed_surface,
            issued_at_unix_millis: window.issued_at_unix_millis,
            expires_at_unix_millis: window.expires_at_unix_millis,
            nonce_bytes: vec![0x73_u8; nonce_byte_length],
        },
    )?;
    let fp_bind = compute_aligned_fingerprint(
        member_id,
        fixture,
        &sample_bind.call_payload.input.inbound_frame,
        &sample_bind.call_payload.input.caller_principal,
        Some(&bad_bind.dispatched),
    )?;
    let twin_p_bind = build_aligned_caller_principal(
        member_id,
        presence_combo.caller_principal_form,
        presence_combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let res_bind = call_ipc(
        ctx.deps,
        sample_bind.call_params,
        IpcCallPayload {
            idempotency_key: sample_bind.call_payload.idempotency_key,
            input_fingerprint: fp_bind.input_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: sample_bind.call_payload.input.inbound_frame,
                caller_principal: sample_bind.call_payload.input.caller_principal,
                presence_nonce: Some(bad_bind.dispatched),
            },
        },
    )
    .await;
    assert_value_refusal_and_recovery(
        member_id,
        sample_bind.expected_operation,
        res_bind,
        &twin_p_bind,
        Some(&bad_bind.expected),
    )?;
    verified = verified
        .checked_add(1)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?;

    // 10. Expired SingleUsePresenceNonce.
    let sample_exp = materialize_single_seeded_sample(SingleSampleParams {
        member_id,
        combo: presence_combo,
        accepted_forms: presence_accepted,
        fixture,
        seed: ctx.seed.wrapping_add(359_u64),
        combo_salt: 30_011_u64,
    })?;
    let Some(ref exp_nonce) = sample_exp.call_payload.input.presence_nonce else {
        return Err(IpcContractViolation::MissingRecoveredPresenceNonce { member_id });
    };
    let exp_view = exp_nonce
        .decode_receipt(PresenceNonceReceiptParams {
            accepted_form: nonce_form,
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    let expired_observed_ts = exp_view.expires_at_unix_millis.saturating_add(1_u64);
    let twin_p_exp = build_aligned_caller_principal(
        member_id,
        presence_combo.caller_principal_form,
        presence_combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let twin_n_exp = clone_nonce_via_decode(member_id, exp_nonce)?;
    let res_exp = call_ipc(
        ctx.deps,
        sample_exp.call_params,
        IpcCallPayload {
            idempotency_key: sample_exp.call_payload.idempotency_key,
            input_fingerprint: sample_exp.call_payload.input_fingerprint,
            observed_at_unix_millis: expired_observed_ts,
            input: sample_exp.call_payload.input,
        },
    )
    .await;
    assert_value_refusal_and_recovery(
        member_id,
        sample_exp.expected_operation,
        res_exp,
        &twin_p_exp,
        Some(&twin_n_exp),
    )?;
    verified = verified
        .checked_add(1)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?;

    // 11. Replayed SingleUsePresenceNonce digest.
    let sample_replay = materialize_single_seeded_sample(SingleSampleParams {
        member_id,
        combo: presence_combo,
        accepted_forms: presence_accepted,
        fixture,
        seed: ctx.seed.wrapping_add(367_u64),
        combo_salt: 30_012_u64,
    })?;
    let Some(ref first_nonce) = sample_replay.call_payload.input.presence_nonce else {
        return Err(IpcContractViolation::MissingRecoveredPresenceNonce { member_id });
    };
    let dup_nonce_for_replay = clone_nonce_via_decode(member_id, first_nonce)?;
    let dup_nonce_expected = clone_nonce_via_decode(member_id, first_nonce)?;
    let replay_frame = sample_replay.call_payload.input.inbound_frame.clone();
    let replay_caller = build_aligned_caller_principal(
        member_id,
        presence_combo.caller_principal_form,
        presence_combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let replay_caller_expected = build_aligned_caller_principal(
        member_id,
        presence_combo.caller_principal_form,
        presence_combo.inbound_frame_form.authority_tier(),
        fixture,
    )?;
    let replay_params = sample_replay.call_params.clone();
    let replay_key = sample_replay.call_payload.idempotency_key;
    let replay_fp = sample_replay.call_payload.input_fingerprint;

    let _ = call_ipc(
        ctx.deps,
        sample_replay.call_params,
        sample_replay.call_payload,
    )
    .await
    .map_err(|source| IpcContractViolation::CallRejectedAcceptedInput {
        member_id,
        source: Box::new(source),
    })?;

    let res_replay = call_ipc(
        ctx.deps,
        replay_params,
        IpcCallPayload {
            idempotency_key: replay_key,
            input_fingerprint: replay_fp,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: replay_frame,
                caller_principal: replay_caller,
                presence_nonce: Some(dup_nonce_for_replay),
            },
        },
    )
    .await;
    assert_value_refusal_and_recovery(
        member_id,
        sample_replay.expected_operation,
        res_replay,
        &replay_caller_expected,
        Some(&dup_nonce_expected),
    )?;
    verified = verified
        .checked_add(1)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?;

    Ok(verified)
}
