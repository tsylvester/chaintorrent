//! Reusable `test-support` producer-contract runner [`run_wallet_producer_contract`] verifying output form conformance, unsigned-intent transcript invariance, and `OutputEmission` presence-ticket commit receipts.

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUsePayloadKind,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentReceiptParams, SignedIntentView, signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    AssembleSignedIntentParams, WalletIdentifier, WalletInput, WalletMemberDeclaration,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBindingReceiptParams, WalletSigningRequest,
    WalletSigningRequestReceiptParams, WalletSigningRequestView, build_wallet_execution_context,
};
use crate::port::WalletInvocationEnvelope;

use super::contract_fixtures::{
    build_scoped_plan_params, materialize_presence_ticket_bytes, materialize_session_auth_bytes,
    synthesize_scoped_handshake_commitment, synthesize_scoped_pq_anchor, synthesize_scoped_session,
    synthesize_scoped_signing_request,
};
use super::contract_types::{checked_increment_case_count, derive_case_seed};
use super::dispatch::call_wallet;
use super::interface::{WalletCallDeps, WalletCallParams, WalletCallPayload};
use super::interface_contract::{
    MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES,
    WalletProducerContractCheck, WalletProducerContractDeps, WalletProducerContractError,
    WalletProducerContractFuture, WalletProducerContractParams, WalletProducerContractPayload,
    WalletProducerContractSuccessReturn, WalletProducerRegressionCase,
};

fn verify_unsigned_fields_and_frame(
    check: WalletProducerContractCheck,
    request_view: &WalletSigningRequestView,
    signed_view: &SignedIntentView,
) -> Result<(), WalletProducerContractError> {
    let expected_nonce = request_view.intent_nonce();
    let actual_nonce = signed_view.intent_nonce();
    let sig_len = signature_byte_bounds_for_scheme(request_view.expected_signer_scheme()).min_bytes;
    let reference_intent = request_view
        .assemble_signed_intent(AssembleSignedIntentParams {
            signature_bytes: vec![0xA5_u8; sig_len],
        })
        .map_err(|err| WalletProducerContractError::SeedGenerationFailed {
            check,
            reason: format!("reference signed intent assembly failed: {err}"),
        })?;
    let reference_view = reference_intent
        .decode_receipt(SignedIntentReceiptParams {
            accepted_form: reference_intent.form_descriptor(),
        })
        .map_err(
            |err| WalletProducerContractError::SignedIntentConformanceFailed {
                check,
                error: Box::new(err),
            },
        )?;
    let expected_frame = reference_view.encode_unsigned_frame().map_err(|err| {
        WalletProducerContractError::SignedIntentConformanceFailed {
            check,
            error: Box::new(err),
        }
    })?;
    let actual_frame = signed_view.encode_unsigned_frame().map_err(|err| {
        WalletProducerContractError::SignedIntentConformanceFailed {
            check,
            error: Box::new(err),
        }
    })?;
    let signer_matches = match (request_view, signed_view) {
        (WalletSigningRequestView::BaseEip712(req), SignedIntentView::EvmEip712(emitted)) => {
            emitted.signer_scheme == req.expected_signer_scheme
                && emitted.signer_key_commitment == req.expected_signer_key_commitment
        }
        (
            WalletSigningRequestView::ChainPqSignIntent(req),
            SignedIntentView::PqNativeMlDsa87(emitted),
        ) => {
            emitted.signer_scheme == req.expected_signer_scheme
                && emitted.signer_key_commitment == req.expected_signer_key_commitment
        }
        (WalletSigningRequestView::BaseEip712(_), SignedIntentView::PqNativeMlDsa87(_))
        | (WalletSigningRequestView::ChainPqSignIntent(_), SignedIntentView::EvmEip712(_)) => false,
    };
    if expected_frame != actual_frame || !signer_matches {
        return Err(WalletProducerContractError::UnsignedFieldsAltered {
            check: WalletProducerContractCheck::UnsignedIntentTranscriptInvariance,
            expected_nonce,
            actual_nonce,
        });
    }
    Ok(())
}

async fn run_single_producer_case(
    call_deps: &WalletCallDeps,
    identifier: WalletIdentifier,
    case: &WalletProducerRegressionCase,
) -> Result<(), WalletProducerContractError> {
    let check = case.check;
    let presence_ticket = match case.presence_ticket_bytes.as_deref() {
        Some(bytes) => Some(materialize_presence_ticket_bytes(bytes).map_err(|reason| {
            WalletProducerContractError::SeedGenerationFailed { check, reason }
        })?),
        None => None,
    };
    let expected_commit_receipt = presence_ticket
        .as_ref()
        .map(|ticket| SingleUseCommitReceipt {
            form_descriptor: ticket.form_descriptor(),
            commit_mode: SingleUseCommitMode::OutputEmission,
        });
    let session_auth_token = match case.session_auth_bytes.as_deref() {
        Some(bytes) => Some(materialize_session_auth_bytes(bytes).map_err(|reason| {
            WalletProducerContractError::SeedGenerationFailed { check, reason }
        })?),
        None => None,
    };

    let decoded_request_view = match case.signing_request.as_ref() {
        Some(req) => Some(
            req.decode_receipt(WalletSigningRequestReceiptParams {
                accepted_form: req.form_descriptor(),
            })
            .map_err(|err| WalletProducerContractError::SeedGenerationFailed {
                check,
                reason: format!("input signing_request failed decode_receipt: {err}"),
            })?,
        ),
        None => None,
    };

    let expected_forms = case.plan_params.expected_output_forms();
    let payload = WalletCallPayload {
        execution_context: case.execution_context,
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: case.plan_params.operation(),
            session_binding: case.session_binding.clone(),
            signing_request: case.signing_request.clone(),
            signer_key_commitment: case.signer_key_commitment.clone(),
            pq_rotation_anchor: case.pq_rotation_anchor.clone(),
            presence_ticket,
            session_auth_token,
        }),
    };
    let output = call_wallet(
        call_deps,
        WalletCallParams {
            identifier,
            plan_params: case.plan_params.clone(),
        },
        payload,
    )
    .await
    .map_err(|err| WalletProducerContractError::AcceptedCallRefused {
        check,
        disposition: err.disposition(),
        failed_capability: err.failed_capability(),
    })?;

    let actual_forms = output.output_forms();
    if actual_forms != expected_forms {
        return Err(WalletProducerContractError::OutputFormMismatch {
            check,
            expected_forms: Box::new(expected_forms),
            actual_forms: Box::new(actual_forms),
        });
    }
    let _verified_session = output
        .verified_session
        .decode_receipt(WalletSessionBindingReceiptParams {
            accepted_form: expected_forms.verified_session_form,
        })
        .map_err(
            |err| WalletProducerContractError::VerifiedSessionConformanceFailed {
                check,
                error: Box::new(err),
            },
        )?;

    if let Some(expected_intent_form) = expected_forms.emitted_signed_intent_form {
        let Some(signed_intent) = output.signed_intent.as_ref() else {
            return Err(WalletProducerContractError::OutputFormMismatch {
                check,
                expected_forms: Box::new(expected_forms),
                actual_forms: Box::new(actual_forms),
            });
        };
        let signed_view = signed_intent
            .decode_receipt(SignedIntentReceiptParams {
                accepted_form: expected_intent_form,
            })
            .map_err(
                |err| WalletProducerContractError::SignedIntentConformanceFailed {
                    check,
                    error: Box::new(err),
                },
            )?;
        if let Some(ref req_view) = decoded_request_view {
            verify_unsigned_fields_and_frame(check, req_view, &signed_view)?;
        }
    }

    if output.presence_commit_receipt != expected_commit_receipt {
        return Err(WalletProducerContractError::PresenceCommitReceiptMismatch {
            check: WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
            expected: expected_commit_receipt,
            actual: output.presence_commit_receipt,
        });
    }
    Ok(())
}

pub(super) fn select_pq_anchor_form(
    declaration: &WalletMemberDeclaration,
    requirement: WalletPqAnchorRequirement,
    case_index: u32,
) -> Option<PqKeyCommitmentFormDescriptor> {
    let accepted: Vec<PqKeyCommitmentFormDescriptor> = declaration
        .accepted_pq_anchor_forms()
        .iter()
        .copied()
        .filter(|&form| requirement.admits_form(Some(form)))
        .collect();
    if accepted.is_empty() {
        return None;
    }
    match requirement {
        WalletPqAnchorRequirement::NotRequired => {
            let parity = case_index.checked_rem(2_u32).unwrap_or(0_u32);
            if parity == 0_u32 {
                None
            } else {
                let idx = usize::try_from(case_index.checked_div(2_u32).unwrap_or(0_u32))
                    .unwrap_or(0_usize)
                    .checked_rem(accepted.len())
                    .unwrap_or(0_usize);
                Some(accepted[idx])
            }
        }
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
        | WalletPqAnchorRequirement::RotationGuardedMlDsa87 => {
            let idx = usize::try_from(case_index)
                .unwrap_or(0_usize)
                .checked_rem(accepted.len())
                .unwrap_or(0_usize);
            Some(accepted[idx])
        }
    }
}

pub(super) fn build_seeded_producer_case(
    declaration: &WalletMemberDeclaration,
    session_form: crate::declaration::WalletSessionFormDescriptor,
    operation: WalletOperationKind,
    base_seed: [u8; 32],
    case_index: u32,
) -> Result<WalletProducerRegressionCase, WalletProducerContractError> {
    let admits_public_ticket = declaration
        .accepted_presence_ticket_payload_kinds()
        .contains(&SingleUsePayloadKind::Public);
    let include_ticket =
        admits_public_ticket && case_index.checked_rem(2_u32).unwrap_or(0_u32) == 1_u32;
    let presence_ticket_policy = if include_ticket {
        WalletPresenceTicketPolicy::MandatoryConfirmation
    } else {
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce
    };
    let check = match (operation, include_ticket) {
        (_, true) => WalletProducerContractCheck::PresenceTicketOutputCommitReceipt,
        (WalletOperationKind::InspectActiveSession, false) => {
            WalletProducerContractCheck::InspectActiveSessionOutput
        }
        (WalletOperationKind::SignExplicitNonceIntent, false) => {
            WalletProducerContractCheck::SignExplicitNonceIntentOutput
        }
    };
    let include_auth = declaration.session_auth_policy()
        == WalletSessionAuthPolicy::MemoryOnlyVerificationToken
        && case_index.checked_rem(2_u32).unwrap_or(0_u32) == 1_u32;
    let session_auth_policy = declaration.session_auth_policy();

    let (plan_params, account, contract, action, scheme) = build_scoped_plan_params(
        declaration,
        session_form,
        operation,
        presence_ticket_policy,
        session_auth_policy,
        declaration.call_bounds(),
    )
    .map_err(|reason| WalletProducerContractError::SeedGenerationFailed { check, reason })?;

    let sess_seed = derive_case_seed(base_seed, 0x11_u8, case_index);
    let (session_binding, sampled_commitment) =
        synthesize_scoped_session(sess_seed, session_form, &account, scheme).map_err(|reason| {
            WalletProducerContractError::SeedGenerationFailed { check, reason }
        })?;

    let signing_request: Option<WalletSigningRequest> = match operation {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => {
            let req_seed = derive_case_seed(base_seed, 0x22_u8, case_index);
            let req_form = session_form.compatible_signing_request_form();
            Some(
                synthesize_scoped_signing_request(
                    req_seed,
                    req_form,
                    &account,
                    &contract,
                    action,
                    scheme,
                    sampled_commitment,
                )
                .map_err(|reason| {
                    WalletProducerContractError::SeedGenerationFailed { check, reason }
                })?,
            )
        }
    };

    let accepted_hc: Vec<HandshakeKeyCommitmentFormDescriptor> = declaration
        .accepted_signer_commitment_forms()
        .iter()
        .copied()
        .filter(|&form| form.admits_scheme(scheme))
        .collect();
    let signer_key_commitment =
        if accepted_hc.is_empty() || case_index.checked_rem(2_u32).unwrap_or(0_u32) == 0_u32 {
            None
        } else {
            let hc_idx = usize::try_from(case_index.checked_div(2_u32).unwrap_or(0_u32))
                .unwrap_or(0_usize)
                .checked_rem(accepted_hc.len())
                .unwrap_or(0_usize);
            let hc_seed = derive_case_seed(base_seed, 0x33_u8, case_index);
            synthesize_scoped_handshake_commitment(
                hc_seed,
                accepted_hc[hc_idx],
                scheme,
                Some(sampled_commitment),
            )
            .map_err(|reason| WalletProducerContractError::SeedGenerationFailed { check, reason })?
        };

    let pq_rotation_anchor =
        match select_pq_anchor_form(declaration, plan_params.pq_anchor_requirement(), case_index) {
            Some(pq_form) => {
                let pq_seed = derive_case_seed(base_seed, 0x44_u8, case_index);
                Some(
                    synthesize_scoped_pq_anchor(pq_seed, pq_form).map_err(|reason| {
                        WalletProducerContractError::SeedGenerationFailed { check, reason }
                    })?,
                )
            }
            None => None,
        };

    let presence_ticket_bytes = include_ticket.then(|| {
        let salt = u8::try_from(case_index.checked_rem(251_u32).unwrap_or(0_u32))
            .unwrap_or(1_u8)
            .saturating_add(1_u8);
        vec![salt; 16]
    });
    let session_auth_bytes = include_auth.then(|| {
        let salt = u8::try_from(case_index.checked_rem(241_u32).unwrap_or(0_u32))
            .unwrap_or(1_u8)
            .saturating_add(7_u8);
        vec![salt; 16]
    });

    Ok(WalletProducerRegressionCase {
        check,
        plan_params,
        execution_context: build_wallet_execution_context(Default::default()),
        session_binding,
        signing_request,
        signer_key_commitment,
        pq_rotation_anchor,
        presence_ticket_bytes,
        session_auth_bytes,
    })
}

/// Reusable `test-support` four-slot `Send`-future producer-contract test runner verifying output conformance, unsigned-intent transcript invariance, and `OutputEmission` commit receipts across persisted regressions and deterministic seeded samples (`IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IW-07, BS32, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MEMBER
/// // Contract: run_wallet_producer_contract refuses zero proptest_cases and unregistered target members ahead of fixture generation or call_wallet execution.
/// // Arrange: empty WalletCallDeps inside WalletProducerContractDeps and zero/unregistered WalletProducerContractParams.
/// // Act: invoke run_wallet_producer_contract and poll both Send futures to Ready.
/// // Assert: returns InvalidProptestCaseCount for 0 cases and UnregisteredTargetMember for empty deps.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::task::{Context, Poll, Waker};
///
/// use wallet_port::call::{
///     MAX_WALLET_CONTRACT_PROPTEST_CASES, MIN_WALLET_CONTRACT_PROPTEST_CASES, WalletCallDeps,
///     WalletProducerContractDeps, WalletProducerContractError, WalletProducerContractParams,
///     WalletProducerContractPayload, run_wallet_producer_contract,
/// };
/// use wallet_port::declaration::WalletIdentifier;
///
/// // Arrange
/// let deps = WalletProducerContractDeps {
///     call_deps: WalletCallDeps {
///         members: BTreeMap::new(),
///     },
/// };
/// let mut cx = Context::from_waker(Waker::noop());
///
/// // Act
/// let Poll::Ready(zero_res) = run_wallet_producer_contract(
///     &deps,
///     WalletProducerContractParams {
///         identifier: WalletIdentifier::Eip1193,
///         proptest_cases: 0,
///         seed: [0x11_u8; 32],
///     },
///     WalletProducerContractPayload {
///         regression_cases: Vec::new(),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
/// let Poll::Ready(missing_res) = run_wallet_producer_contract(
///     &deps,
///     WalletProducerContractParams {
///         identifier: WalletIdentifier::WalletConnect,
///         proptest_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         seed: [0x11_u8; 32],
///     },
///     WalletProducerContractPayload {
///         regression_cases: Vec::new(),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx) else {
///     return Err("future must resolve immediately".into());
/// };
///
/// // Assert
/// assert_eq!(
///     zero_res,
///     Err(WalletProducerContractError::InvalidProptestCaseCount {
///         min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
///         max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
///         actual_cases: 0,
///     })
/// );
/// assert_eq!(
///     missing_res,
///     Err(WalletProducerContractError::UnregisteredTargetMember {
///         identifier: WalletIdentifier::WalletConnect,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_wallet_producer_contract<'a>(
    deps: &'a WalletProducerContractDeps,
    params: WalletProducerContractParams,
    payload: WalletProducerContractPayload,
) -> WalletProducerContractFuture<'a> {
    Box::pin(async move {
        if params.proptest_cases < MIN_WALLET_CONTRACT_PROPTEST_CASES
            || params.proptest_cases > MAX_WALLET_CONTRACT_PROPTEST_CASES
        {
            return Err(WalletProducerContractError::InvalidProptestCaseCount {
                min_cases: MIN_WALLET_CONTRACT_PROPTEST_CASES,
                max_cases: MAX_WALLET_CONTRACT_PROPTEST_CASES,
                actual_cases: params.proptest_cases,
            });
        }
        let Some(registered) = deps.call_deps.members.get(&params.identifier) else {
            return Err(WalletProducerContractError::UnregisteredTargetMember {
                identifier: params.identifier,
            });
        };
        if registered.declaration.member_id() != params.identifier {
            return Err(WalletProducerContractError::DeclarationKeyMismatch {
                key: params.identifier,
                declared_member: registered.declaration.member_id(),
            });
        }

        let declaration = registered.declaration.clone();
        let mut cases_verified: u32 = 0_u32;

        for regression in &payload.regression_cases {
            run_single_producer_case(&deps.call_deps, params.identifier, regression).await?;
            cases_verified = checked_increment_case_count(cases_verified)
                .ok_or(WalletProducerContractError::CaseCounterOverflow)?;
        }

        let session_forms: Vec<_> = declaration
            .accepted_session_forms()
            .iter()
            .copied()
            .collect();
        let operations: Vec<_> = declaration.accepted_operations().iter().copied().collect();
        let mut seed_cursor: u32 = 0_u32;

        for session_form in session_forms {
            for operation in &operations {
                for _ in 0..params.proptest_cases {
                    let case = build_seeded_producer_case(
                        &declaration,
                        session_form,
                        *operation,
                        params.seed,
                        seed_cursor,
                    )?;
                    seed_cursor = seed_cursor.wrapping_add(1_u32);
                    run_single_producer_case(&deps.call_deps, params.identifier, &case).await?;
                    cases_verified = checked_increment_case_count(cases_verified)
                        .ok_or(WalletProducerContractError::CaseCounterOverflow)?;
                }
            }
        }

        Ok(WalletProducerContractSuccessReturn { cases_verified })
    })
}
