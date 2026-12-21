//! Shared refusal assertions and three-step `XA-02` interactive presence confirmation and replay-prevention verification for [`super::port_contract`].

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::call::{IpcCallPayload, IpcCallReturn, IpcContractFixturePayload, call_ipc};
use crate::declaration::{
    IpcControlPrincipalConstructorParams, IpcControlPrincipalFormDescriptor,
    IpcControlPrincipalProduct, IpcControlPrincipalView, IpcDeclarationError, IpcFrameDirection,
    IpcFrameEnvelopeReceiptParams, IpcIdentifier, IpcMemberDeclaration, IpcOperationIdentifier,
    IpcPresenceReceiptParams, SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
};
use crate::error::{IpcDisposition, IpcError, IpcRefusalDetail};
use crate::port::{IpcInput, IpcPresenceConfirmationOutcome};

use super::interface::{IpcPortContractDeps, IpcPortContractViolation, IpcSubstituteServiceState};
use super::interface_contract::{PortContractCountResult, PortContractUnitResult};
use super::port_contract_scenarios::{build_scenario_call, find_presence_template};

pub(super) struct RefusalExpectation<'a> {
    pub(super) state: IpcSubstituteServiceState,
    pub(super) member_id: IpcIdentifier,
    pub(super) operation: IpcOperationIdentifier,
    pub(super) expected_disposition: IpcDisposition,
    pub(super) expected_detail: &'a IpcRefusalDetail,
    pub(super) expected_principal: &'a IpcControlPrincipalProduct,
    pub(super) expected_nonce: Option<&'a SingleUsePresenceNonce>,
}

pub(super) fn checked_inc(
    state: IpcSubstituteServiceState,
    count: usize,
) -> PortContractCountResult {
    count
        .checked_add(1)
        .ok_or(IpcPortContractViolation::ScenarioFixtureEncoding {
            state,
            source: IpcDeclarationError::ArithmeticOverflow,
        })
}

pub(super) fn check_pre_effect_recovery(
    state: IpcSubstituteServiceState,
    member_id: IpcIdentifier,
    error: IpcError,
    expected_principal: &IpcControlPrincipalProduct,
    expected_nonce: Option<&SingleUsePresenceNonce>,
) -> PortContractUnitResult {
    let recovered = error.into_unconsumed_inputs();
    if recovered.control_principal.as_ref() != Some(expected_principal)
        || recovered.presence_nonce.as_ref() != expected_nonce
    {
        return Err(IpcPortContractViolation::ScenarioInputRecoveryMismatch { state, member_id });
    }
    Ok(())
}

pub(super) fn verify_refusal(
    expect: RefusalExpectation<'_>,
    result: IpcCallReturn,
) -> PortContractUnitResult {
    let Err(error) = result else {
        return Err(IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: expect.state,
            operation: expect.operation,
        });
    };
    if error.disposition() != expect.expected_disposition {
        return Err(IpcPortContractViolation::ScenarioDispositionMismatch {
            state: expect.state,
            expected: expect.expected_disposition,
            actual: error.disposition(),
        });
    }
    if error.member_id() != Some(expect.member_id)
        || error.refusal_detail() != Some(expect.expected_detail)
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: expect.state,
            member_id: expect.member_id,
        });
    }
    check_pre_effect_recovery(
        expect.state,
        expect.member_id,
        error,
        expect.expected_principal,
        expect.expected_nonce,
    )
}

pub(super) async fn verify_presence_state_transitions(
    deps: &IpcPortContractDeps,
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
) -> PortContractCountResult {
    let member_id = declaration.member_id();
    let Some(presence_template_res) = find_presence_template(declaration, fixture) else {
        return Ok(0);
    };
    let template = presence_template_res?;
    let Some(nonce_form) = template.presence_nonce_form else {
        return Ok(0);
    };
    let Some(receipt_form) = template.presence_receipt_form else {
        return Ok(0);
    };
    let Some(expected_surface) = template.allowed_surface else {
        return Ok(0);
    };

    let prompt_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::PresencePromptRejected)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::PresencePromptRejected,
        })?;
    let normal_deps = deps
        .scenarios
        .get(&IpcSubstituteServiceState::Normal)
        .ok_or(IpcPortContractViolation::MissingScenario {
            state: IpcSubstituteServiceState::Normal,
        })?;

    let mut verified: usize = 0;

    // Step 1: PresencePromptRejected returns PresenceConfirmationRejected and recovers caller_principal + SingleUsePresenceNonce intact.
    let step1_call = build_scenario_call(
        declaration,
        &template,
        fixture,
        IpcSubstituteServiceState::PresencePromptRejected,
        0xC7_u8,
    )?;
    let saved_call_params = step1_call.call_params.clone();
    let saved_idempotency_key = step1_call.idempotency_key;
    let saved_fingerprint = step1_call.input_fingerprint;
    let saved_inbound_frame = step1_call.inbound_frame_copy;
    let saved_operation = step1_call.operation;
    let saved_correlation_id = step1_call.correlation_id;
    let saved_nonce_view =
        step1_call
            .nonce_view
            .ok_or(IpcPortContractViolation::ScenarioFixtureEncoding {
                state: IpcSubstituteServiceState::PresencePromptRejected,
                source: IpcDeclarationError::MissingPresenceSurfaceForEscalation,
            })?;
    let saved_nonce_digest =
        step1_call
            .nonce_digest
            .ok_or(IpcPortContractViolation::ScenarioFixtureEncoding {
                state: IpcSubstituteServiceState::PresencePromptRejected,
                source: IpcDeclarationError::ZeroNonceDigest,
            })?;
    let saved_installing_principal = step1_call.installing_principal.ok_or(
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            source: IpcDeclarationError::MissingPrincipalForControlCaller,
        },
    )?;

    let step1_res = call_ipc(prompt_deps, step1_call.call_params, step1_call.call_payload).await;
    let Err(step1_err) = step1_res else {
        return Err(IpcPortContractViolation::UnexpectedScenarioSuccess {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            operation: saved_operation,
        });
    };
    if step1_err.disposition() != IpcDisposition::ValueRefusal {
        return Err(IpcPortContractViolation::ScenarioDispositionMismatch {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            expected: IpcDisposition::ValueRefusal,
            actual: step1_err.disposition(),
        });
    }
    let expected_prompt_detail = IpcRefusalDetail::PresenceConfirmationRejected {
        operation: saved_operation,
        surface: expected_surface,
    };
    if step1_err.member_id() != Some(member_id)
        || step1_err.refusal_detail() != Some(&expected_prompt_detail)
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            member_id,
        });
    }
    let recovered = step1_err.into_unconsumed_inputs();
    if recovered.control_principal.as_ref() != Some(&step1_call.expected_principal)
        || recovered.presence_nonce.as_ref() != step1_call.expected_nonce.as_ref()
    {
        return Err(IpcPortContractViolation::ScenarioInputRecoveryMismatch {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            member_id,
        });
    }
    let (Some(recovered_principal), Some(recovered_nonce)) =
        (recovered.control_principal, recovered.presence_nonce)
    else {
        return Err(IpcPortContractViolation::ScenarioInputRecoveryMismatch {
            state: IpcSubstituteServiceState::PresencePromptRejected,
            member_id,
        });
    };
    verified = checked_inc(IpcSubstituteServiceState::PresencePromptRejected, verified)?;

    // Step 2: Re-submit the exact recovered SingleUsePresenceNonce to Normal and verify Confirmed output.
    let step2_res = call_ipc(
        normal_deps,
        saved_call_params.clone(),
        IpcCallPayload {
            idempotency_key: saved_idempotency_key,
            input_fingerprint: saved_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: saved_inbound_frame.clone(),
                caller_principal: recovered_principal,
                presence_nonce: Some(recovered_nonce),
            },
        },
    )
    .await;
    let step2_output =
        step2_res.map_err(
            |source| IpcPortContractViolation::RecoveredNonceFollowUpFailed {
                member_id,
                source: Box::new(source),
            },
        )?;
    let decoded_out = step2_output
        .outbound_frame
        .decode_receipt(IpcFrameEnvelopeReceiptParams {
            accepted_form: template.outbound_frame_form,
        })
        .map_err(|_| IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::Normal,
            member_id,
        })?;
    if decoded_out.direction != IpcFrameDirection::Outbound
        || decoded_out.operation != saved_operation
        || decoded_out.correlation_id != saved_correlation_id
        || decoded_out.idempotency_key != Some(saved_idempotency_key)
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::Normal,
            member_id,
        });
    }
    let IpcPresenceConfirmationOutcome::Confirmed(confirmed) = step2_output.presence_outcome else {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::Normal,
            member_id,
        });
    };
    let decoded_receipt = confirmed
        .presence_receipt
        .decode_receipt(IpcPresenceReceiptParams {
            accepted_form: receipt_form,
        })
        .map_err(|_| IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::Normal,
            member_id,
        })?;
    let expected_su_form = nonce_form.single_use_form_descriptor().map_err(|source| {
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state: IpcSubstituteServiceState::Normal,
            source,
        }
    })?;
    if decoded_receipt.operation != saved_operation
        || decoded_receipt.correlation_id != saved_correlation_id
        || decoded_receipt.principal != saved_installing_principal
        || decoded_receipt.confirmation_surface != expected_surface
        || decoded_receipt.nonce_digest != saved_nonce_digest
        || decoded_receipt.confirmed_at_unix_millis != fixture.observed_at_unix_millis
        || !decoded_receipt.consent_trace_recorded
        || confirmed.commit_receipt.form_descriptor != expected_su_form
        || confirmed.commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
    {
        return Err(IpcPortContractViolation::ScenarioErrorCauseMismatch {
            state: IpcSubstituteServiceState::Normal,
            member_id,
        });
    }
    verified = checked_inc(IpcSubstituteServiceState::Normal, verified)?;

    // Step 3: Replay a duplicate SingleUsePresenceNonce carrying identical nonce material to Normal.
    let duplicate_nonce =
        SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: saved_nonce_view.clone(),
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding {
            state: IpcSubstituteServiceState::Normal,
            source,
        })?;
    let twin_duplicate_nonce =
        SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: saved_nonce_view,
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding {
            state: IpcSubstituteServiceState::Normal,
            source,
        })?;
    let replay_auth_token = match template.caller_principal_form {
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            token_secret_form, ..
        } => fixture.control_auth_tokens.get(&token_secret_form).cloned(),
        IpcControlPrincipalFormDescriptor::PackageCallerOnly
        | IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { .. } => None,
    };
    let replay_caller = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: template.caller_principal_form,
        view: IpcControlPrincipalView {
            authority_tier: template.inbound_frame_form.authority_tier(),
            auth_mechanism: template.caller_principal_form.auth_mechanism(),
            principal: Some(saved_installing_principal),
            auth_token: replay_auth_token,
        },
    })
    .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding {
        state: IpcSubstituteServiceState::Normal,
        source,
    })?;
    let replay_res = call_ipc(
        normal_deps,
        saved_call_params,
        IpcCallPayload {
            idempotency_key: saved_idempotency_key,
            input_fingerprint: saved_fingerprint,
            observed_at_unix_millis: fixture.observed_at_unix_millis,
            input: IpcInput {
                inbound_frame: saved_inbound_frame,
                caller_principal: replay_caller,
                presence_nonce: Some(duplicate_nonce),
            },
        },
    )
    .await;
    verify_refusal(
        RefusalExpectation {
            state: IpcSubstituteServiceState::Normal,
            member_id,
            operation: saved_operation,
            expected_disposition: IpcDisposition::ValueRefusal,
            expected_detail: &IpcRefusalDetail::AlreadyClaimedSingleUseOutput,
            expected_principal: &step1_call.expected_principal,
            expected_nonce: Some(&twin_duplicate_nonce),
        },
        replay_res,
    )?;
    verified = checked_inc(IpcSubstituteServiceState::Normal, verified)?;

    Ok(verified)
}
