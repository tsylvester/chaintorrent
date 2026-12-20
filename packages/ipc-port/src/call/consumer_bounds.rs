//! Static declared bound checks and live `call_ipc` bound cutoff checks for [`super::consumer_contract`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES, IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES,
    IpcControlPrincipalFormDescriptor, IpcDeclarationDomain, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcIdentifier,
    IpcPlanParameters, IpcPlanParametersConstructorParams, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_INBOUND_QUEUE_DEPTH,
    MAX_IPC_DEADLINE_MILLIS, MAX_PRE_PARSE_FRAME_BYTES, MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MAX_PRESENCE_NONCE_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES, MIN_INBOUND_QUEUE_DEPTH,
    MIN_IPC_DEADLINE_MILLIS, MIN_PRE_PARSE_FRAME_BYTES, MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
    MIN_PRESENCE_NONCE_BYTES, PreParseFrameSizeCheckParams, PresenceNonceReceiptParams,
    PresenceNonceView, SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
};
use crate::port::IpcInput;

use super::call_ipc;
use super::contract_fixtures::{compute_aligned_fingerprint, installing_principal_for_form};
use super::contract_samples::materialize_single_seeded_sample;
use super::interface::{
    IpcCallDeps, IpcCallPayload, IpcContractFixturePayload, IpcContractViolation,
};
use super::interface_contract::{
    AcceptedConsumerCombination, AcceptedFormCombination, ContractCountResult, SingleSampleParams,
};

fn increment_count(member_id: IpcIdentifier, current: usize, delta: usize) -> ContractCountResult {
    current
        .checked_add(delta)
        .ok_or(IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })
}

fn check_bound_cases<T: Copy, F: Fn(T) -> bool>(
    member_id: IpcIdentifier,
    domain: IpcDeclarationDomain,
    valid_cases: &[T],
    invalid_cases: &[T],
    is_valid: F,
) -> ContractCountResult {
    let mut verified: usize = 0;
    for &case in valid_cases {
        if !is_valid(case) {
            return Err(IpcContractViolation::BoundCheck { member_id, domain });
        }
        verified = increment_count(member_id, verified, 1)?;
    }
    for &case in invalid_cases {
        if is_valid(case) {
            return Err(IpcContractViolation::BoundCheck { member_id, domain });
        }
        verified = increment_count(member_id, verified, 1)?;
    }
    Ok(verified)
}

pub(super) fn check_static_declared_bounds(
    member_id: IpcIdentifier,
    first_combo: &AcceptedFormCombination,
) -> ContractCountResult {
    let mut verified: usize = 0;

    // Frame bytes: 256..=1_048_576 and queue depth 1..=1_024.
    let valid_bounds = [
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MAX_INBOUND_QUEUE_DEPTH,
        },
    ];
    let invalid_bounds = [
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES.saturating_sub(1),
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1),
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES.saturating_sub(1),
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MAX_PRE_PARSE_FRAME_BYTES.saturating_add(1),
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH,
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MIN_INBOUND_QUEUE_DEPTH.saturating_sub(1),
        },
        IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
            max_inbound_queue_depth: MAX_INBOUND_QUEUE_DEPTH.saturating_add(1),
        },
    ];
    verified = increment_count(
        member_id,
        verified,
        check_bound_cases(
            member_id,
            IpcDeclarationDomain::FrameBoundForm,
            &valid_bounds,
            &invalid_bounds,
            |bound| bound.validate().is_ok(),
        )?,
    )?;

    // Request deadline bounds: 100..=60_000 ms.
    let valid_deadlines = [MIN_IPC_DEADLINE_MILLIS, MAX_IPC_DEADLINE_MILLIS];
    let invalid_deadlines = [
        MIN_IPC_DEADLINE_MILLIS.saturating_sub(1),
        MAX_IPC_DEADLINE_MILLIS.saturating_add(1),
    ];
    verified = increment_count(
        member_id,
        verified,
        check_bound_cases(
            member_id,
            IpcDeclarationDomain::IpcOperation,
            &valid_deadlines,
            &invalid_deadlines,
            |deadline_millis| {
                IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                    endpoint_label: first_combo.plan_params.endpoint_label().clone(),
                    frame_bound: first_combo.frame_bound,
                    allowed_operations: first_combo.plan_params.allowed_operations().clone(),
                    max_caller_authority_tier: first_combo.plan_params.max_caller_authority_tier(),
                    required_presence_surfaces: first_combo
                        .plan_params
                        .required_presence_surfaces()
                        .clone(),
                    presence_ttl_millis: first_combo.plan_params.presence_ttl_millis(),
                    request_deadline_millis: deadline_millis,
                })
                .is_ok()
            },
        )?,
    )?;

    // Control auth token bounds: 32..=64 bytes.
    let valid_token_lens = [MIN_CONTROL_AUTH_TOKEN_BYTES, MAX_CONTROL_AUTH_TOKEN_BYTES];
    let invalid_token_lens = [
        MIN_CONTROL_AUTH_TOKEN_BYTES.saturating_sub(1),
        MAX_CONTROL_AUTH_TOKEN_BYTES.saturating_add(1),
    ];
    verified = increment_count(
        member_id,
        verified,
        check_bound_cases(
            member_id,
            IpcDeclarationDomain::ControlPrincipalForm,
            &valid_token_lens,
            &invalid_token_lens,
            |declared_byte_length| {
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    token_secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length,
                    },
                    allows_local_presence_escalation: true,
                }
                .validate()
                .is_ok()
            },
        )?,
    )?;

    // Nonce bytes (32..=64) and presence TTL (5_000..=300_000 ms).
    let valid_nonces = [
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MAX_PRESENCE_NONCE_BYTES,
            max_ttl_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            allowed_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        },
    ];
    let invalid_nonces = [
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES.saturating_sub(1),
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MAX_PRESENCE_NONCE_BYTES.saturating_add(1),
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
            max_ttl_millis: MIN_PRESENCE_CONFIRMATION_TTL_MILLIS.saturating_sub(1),
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length: MIN_PRESENCE_NONCE_BYTES,
            max_ttl_millis: MAX_PRESENCE_CONFIRMATION_TTL_MILLIS.saturating_add(1),
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
    ];
    verified = increment_count(
        member_id,
        verified,
        check_bound_cases(
            member_id,
            IpcDeclarationDomain::PresenceNonceForm,
            &valid_nonces,
            &invalid_nonces,
            |nonce| nonce.validate().is_ok(),
        )?,
    )?;

    // Pre-parse max_inbound_frame_bytes exact cutoff check.
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        ..
    } = first_combo.frame_bound;
    verified = increment_count(
        member_id,
        verified,
        check_bound_cases(
            member_id,
            IpcDeclarationDomain::FrameEnvelopeForm,
            &[max_inbound_frame_bytes],
            &[max_inbound_frame_bytes.saturating_add(1)],
            |declared_frame_bytes| {
                first_combo
                    .frame_bound
                    .check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
                        direction: IpcFrameDirection::Inbound,
                        declared_frame_bytes,
                    })
                    .is_ok()
            },
        )?,
    )?;

    Ok(verified)
}

pub(super) async fn check_live_bound_cutoffs(
    deps: &IpcCallDeps,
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

    // Exact max_inbound_frame_bytes live call_ipc check (at-bound must succeed).
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes,
        max_outbound_frame_bytes,
        max_inbound_queue_depth,
    } = first_combo.frame_bound;
    let header_width = if first_combo.inbound_frame_form.requires_idempotency_key() {
        IPC_FRAME_ENVELOPE_MAX_HEADER_BYTES
    } else {
        IPC_FRAME_ENVELOPE_BASE_HEADER_BYTES
    };
    let exact_body_len = usize::try_from(max_inbound_frame_bytes)
        .map_err(|_| IpcContractViolation::SampleEncoding {
            member_id,
            source: IpcDeclarationError::ArithmeticOverflow,
        })?
        .saturating_sub(header_width);

    let sample_at_bound = materialize_single_seeded_sample(SingleSampleParams {
        member_id,
        combo: first_combo,
        accepted_forms: first_accepted,
        fixture,
        seed: seed.wrapping_add(251_u64),
        combo_salt: 25_001_u64,
    })?;
    let exact_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: first_combo.inbound_frame_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: sample_at_bound.expected_operation,
            correlation_id: sample_at_bound.expected_correlation_id,
            idempotency_key: sample_at_bound.expected_frame_idempotency_key,
            payload_body: vec![0x42_u8; exact_body_len],
        },
    })
    .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
    let exact_fp = compute_aligned_fingerprint(
        member_id,
        fixture,
        &exact_frame,
        &sample_at_bound.call_payload.input.caller_principal,
        sample_at_bound.call_payload.input.presence_nonce.as_ref(),
    )?;
    if call_ipc(
        deps,
        sample_at_bound.call_params,
        IpcCallPayload {
            idempotency_key: sample_at_bound.call_payload.idempotency_key,
            input_fingerprint: exact_fp.input_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: exact_frame,
                caller_principal: sample_at_bound.call_payload.input.caller_principal,
                presence_nonce: sample_at_bound.call_payload.input.presence_nonce,
            },
        },
    )
    .await
    .is_err()
    {
        return Err(IpcContractViolation::BoundCheck {
            member_id,
            domain: IpcDeclarationDomain::FrameEnvelopeForm,
        });
    }
    verified = increment_count(member_id, verified, 1)?;

    // Just-outside max_inbound_frame_bytes (+1 byte) when room remains below MAX_PRE_PARSE_FRAME_BYTES.
    if max_inbound_frame_bytes < MAX_PRE_PARSE_FRAME_BYTES {
        let looser_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: max_inbound_frame_bytes.saturating_add(1),
            max_outbound_frame_bytes,
            max_inbound_queue_depth,
        };
        let looser_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
            direction: IpcFrameDirection::Inbound,
            frame_bound: looser_bound,
            authority_tier: first_combo.inbound_frame_form.authority_tier(),
            requires_idempotency_key: first_combo.inbound_frame_form.requires_idempotency_key(),
        };
        let sample_over = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: first_combo,
            accepted_forms: first_accepted,
            fixture,
            seed: seed.wrapping_add(257_u64),
            combo_salt: 25_002_u64,
        })?;
        let over_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
            form_descriptor: looser_form,
            view: IpcFrameEnvelopeView {
                direction: IpcFrameDirection::Inbound,
                operation: sample_over.expected_operation,
                correlation_id: sample_over.expected_correlation_id,
                idempotency_key: sample_over.expected_frame_idempotency_key,
                payload_body: vec![0x42_u8; exact_body_len.saturating_add(1)],
            },
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
        let res_over = call_ipc(
            deps,
            sample_over.call_params,
            IpcCallPayload {
                idempotency_key: sample_over.call_payload.idempotency_key,
                input_fingerprint: sample_over.call_payload.input_fingerprint,
                observed_at_unix_millis: fixture.observed_at_unix_millis,
                input: IpcInput {
                    inbound_frame: over_frame,
                    caller_principal: sample_over.call_payload.input.caller_principal,
                    presence_nonce: sample_over.call_payload.input.presence_nonce,
                },
            },
        )
        .await;
        if res_over.is_ok() {
            return Err(IpcContractViolation::BoundCheck {
                member_id,
                domain: IpcDeclarationDomain::FrameEnvelopeForm,
            });
        }
        verified = increment_count(member_id, verified, 1)?;
    }

    // Exact expires_at_unix_millis cutoff on presence-required operation: (expires_at - 1) succeeds, (expires_at) fails.
    if let Some(presence_entry) = combinations
        .iter()
        .find(|entry| entry.combination.presence_nonce_form.is_some())
        && let Some(
            nonce_form @ IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                nonce_byte_length,
                principal_form,
                allowed_surface,
                ..
            },
        ) = presence_entry.combination.presence_nonce_form
    {
        let presence_combo = &presence_entry.combination;
        let presence_accepted = &presence_entry.accepted_forms;
        let sample_before = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: presence_combo,
            accepted_forms: presence_accepted,
            fixture,
            seed: seed.wrapping_add(263_u64),
            combo_salt: 25_003_u64,
        })?;
        let Some(ref n_before) = sample_before.call_payload.input.presence_nonce else {
            return Err(IpcContractViolation::MissingRecoveredPresenceNonce { member_id });
        };
        let before_view = n_before
            .decode_receipt(PresenceNonceReceiptParams {
                accepted_form: nonce_form,
            })
            .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
        let last_valid_ts = before_view.expires_at_unix_millis.saturating_sub(1);
        if call_ipc(
            deps,
            sample_before.call_params,
            IpcCallPayload {
                idempotency_key: sample_before.call_payload.idempotency_key,
                input_fingerprint: sample_before.call_payload.input_fingerprint,
                observed_at_unix_millis: last_valid_ts,
                input: sample_before.call_payload.input,
            },
        )
        .await
        .is_err()
        {
            return Err(IpcContractViolation::BoundCheck {
                member_id,
                domain: IpcDeclarationDomain::PresenceNonceForm,
            });
        }

        let sample_at_exp = materialize_single_seeded_sample(SingleSampleParams {
            member_id,
            combo: presence_combo,
            accepted_forms: presence_accepted,
            fixture,
            seed: seed.wrapping_add(269_u64),
            combo_salt: 25_004_u64,
        })?;
        let exact_exp_nonce_view = PresenceNonceView {
            operation: sample_at_exp.expected_operation,
            correlation_id: sample_at_exp.expected_correlation_id,
            principal: installing_principal_for_form(fixture, principal_form),
            allowed_surface,
            issued_at_unix_millis: before_view.issued_at_unix_millis,
            expires_at_unix_millis: before_view.expires_at_unix_millis,
            nonce_bytes: vec![0x8C_u8; nonce_byte_length],
        };
        let exp_nonce = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: exact_exp_nonce_view,
        })
        .map_err(|source| IpcContractViolation::SampleEncoding { member_id, source })?;
        let exp_fp = compute_aligned_fingerprint(
            member_id,
            fixture,
            &sample_at_exp.call_payload.input.inbound_frame,
            &sample_at_exp.call_payload.input.caller_principal,
            Some(&exp_nonce),
        )?;
        let res_at_exp = call_ipc(
            deps,
            sample_at_exp.call_params,
            IpcCallPayload {
                idempotency_key: sample_at_exp.call_payload.idempotency_key,
                input_fingerprint: exp_fp.input_fingerprint,
                observed_at_unix_millis: before_view.expires_at_unix_millis,
                input: IpcInput {
                    inbound_frame: sample_at_exp.call_payload.input.inbound_frame,
                    caller_principal: sample_at_exp.call_payload.input.caller_principal,
                    presence_nonce: Some(exp_nonce),
                },
            },
        )
        .await;
        if res_at_exp.is_ok() {
            return Err(IpcContractViolation::BoundCheck {
                member_id,
                domain: IpcDeclarationDomain::PresenceNonceForm,
            });
        }
        verified = increment_count(member_id, verified, 2)?;
    }

    Ok(verified)
}
