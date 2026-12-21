//! Scenario template selection and deterministic request materialization helpers for [`super::port_contract`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::call::{IpcCallParams, IpcCallPayload, IpcContractFixturePayload};
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcDeclarationError, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeView,
    IpcFrameFingerprintParams, IpcMemberDeclaration, IpcOperationIdentifier, IpcPlanParameters,
    IpcPlanParametersConstructorParams, IpcPresenceNonceFormDescriptor, IpcPrincipalAuthMechanism,
    IpcProductKeyedDigestParams, PresenceNonceKeyedDigestParams, PresenceNonceView,
    SingleUsePresenceNonce, SingleUsePresenceNonceConstructorParams,
};
use crate::port::{
    IpcControlPrincipalBinding, IpcInput, IpcPortAuthorityBinding, IpcPortParams,
    IpcPresenceEscalationBinding,
};

use super::interface::{IpcPortContractViolation, IpcSubstituteServiceState};
use super::interface_contract::{
    BuiltCallerPrincipal, BuiltCallerPrincipalResult, BuiltScenarioCall, BuiltScenarioCallResult,
    OptionalScenarioTemplateResult, ScenarioTemplate, ScenarioTemplateResult,
};

const PORT_CONTRACT_ENDPOINT_LABEL: &str = "chaintorrent.port-contract.ipc-v1";
pub(super) const PORT_CONTRACT_DEADLINE_MILLIS: u64 = 5_000_u64;
const PORT_CONTRACT_ISSUED_OFFSET_MILLIS: u64 = 1_000_u64;

fn installing_principal_for_form(
    fixture: &IpcContractFixturePayload,
    form: PrincipalIdFormDescriptor,
) -> PrincipalId {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => fixture.installing_evm_principal.clone(),
        PrincipalIdFormDescriptor::ProtocolBytes64 => fixture.installing_pq_principal.clone(),
    }
}

fn frame_bound_within_ceiling(
    candidate: IpcFrameBoundFormDescriptor,
    ceiling: IpcFrameBoundFormDescriptor,
) -> bool {
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: cand_in,
        max_outbound_frame_bytes: cand_out,
        max_inbound_queue_depth: cand_q,
    } = candidate;
    let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: ceil_in,
        max_outbound_frame_bytes: ceil_out,
        max_inbound_queue_depth: ceil_q,
    } = ceiling;
    cand_in <= ceil_in && cand_out <= ceil_out && cand_q <= ceil_q
}

fn select_template_matching<F>(
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
    state: IpcSubstituteServiceState,
    predicate: F,
) -> OptionalScenarioTemplateResult
where
    F: Fn(IpcControlPrincipalFormDescriptor, IpcFrameEnvelopeFormDescriptor) -> bool,
{
    let endpoint_label = match IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
        label: PORT_CONTRACT_ENDPOINT_LABEL.to_owned(),
    }) {
        Ok(label) => label,
        Err(source) => {
            return Some(Err(IpcPortContractViolation::ScenarioFixtureEncoding {
                state,
                source,
            }));
        }
    };

    for &frame_bound in declaration.accepted_frame_bounds() {
        for &outbound_form in declaration.emitted_outbound_frame_forms() {
            if !frame_bound_within_ceiling(outbound_form.frame_bound(), frame_bound) {
                continue;
            }
            let tier = outbound_form.authority_tier();
            let requires_key = outbound_form.requires_idempotency_key();
            let inbound_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
                direction: IpcFrameDirection::Inbound,
                frame_bound,
                authority_tier: tier,
                requires_idempotency_key: requires_key,
            };
            if inbound_form.validate().is_err() {
                continue;
            }
            let matching_ops: BTreeSet<IpcOperationIdentifier> = declaration
                .supported_operations()
                .iter()
                .copied()
                .filter(|op| {
                    tier.satisfies_required_tier(op.required_authority_tier())
                        && op.is_mutating() == requires_key
                        && (tier == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence)
                            == op.requires_local_presence()
                })
                .collect();
            let Some(&operation) = matching_ops.iter().next() else {
                continue;
            };

            for &principal_form in declaration.accepted_principal_forms() {
                if !predicate(principal_form, outbound_form) {
                    continue;
                }
                let tier_ok = match principal_form {
                    IpcControlPrincipalFormDescriptor::PackageCallerOnly => {
                        tier == IpcCallerAuthorityTier::AnyLocalCaller
                    }
                    IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
                        allows_local_presence_escalation,
                        ..
                    }
                    | IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                        allows_local_presence_escalation,
                        ..
                    } => match tier {
                        IpcCallerAuthorityTier::AnyLocalCaller => false,
                        IpcCallerAuthorityTier::ControlPrincipal => true,
                        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                            allows_local_presence_escalation
                        }
                    },
                };
                if !tier_ok {
                    continue;
                }

                match tier {
                    IpcCallerAuthorityTier::AnyLocalCaller => {
                        let plan_params =
                            match IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                                endpoint_label: endpoint_label.clone(),
                                frame_bound,
                                allowed_operations: matching_ops,
                                max_caller_authority_tier: tier,
                                required_presence_surfaces: BTreeSet::new(),
                                presence_ttl_millis: None,
                                request_deadline_millis: PORT_CONTRACT_DEADLINE_MILLIS,
                            }) {
                                Ok(plan) => plan,
                                Err(source) => {
                                    return Some(Err(
                                        IpcPortContractViolation::ScenarioFixtureEncoding {
                                            state,
                                            source,
                                        },
                                    ));
                                }
                            };
                        return Some(Ok(ScenarioTemplate {
                            frame_bound,
                            inbound_frame_form: inbound_form,
                            outbound_frame_form: outbound_form,
                            caller_principal_form: principal_form,
                            operation,
                            plan_params,
                            authority_binding: IpcPortAuthorityBinding::PackageCallerOnly,
                            presence_nonce_form: None,
                            presence_receipt_form: None,
                            allowed_surface: None,
                        }));
                    }
                    IpcCallerAuthorityTier::ControlPrincipal => {
                        let Some(pf) = principal_form.principal_form() else {
                            continue;
                        };
                        let control_binding = IpcControlPrincipalBinding {
                            installing_principal: installing_principal_for_form(fixture, pf),
                            accepted_principal_forms: BTreeSet::from([principal_form]),
                            expected_token_secret_form: principal_form.token_secret_form(),
                        };
                        let plan_params =
                            match IpcPlanParameters::try_new(IpcPlanParametersConstructorParams {
                                endpoint_label: endpoint_label.clone(),
                                frame_bound,
                                allowed_operations: matching_ops,
                                max_caller_authority_tier: tier,
                                required_presence_surfaces: BTreeSet::new(),
                                presence_ttl_millis: None,
                                request_deadline_millis: PORT_CONTRACT_DEADLINE_MILLIS,
                            }) {
                                Ok(plan) => plan,
                                Err(source) => {
                                    return Some(Err(
                                        IpcPortContractViolation::ScenarioFixtureEncoding {
                                            state,
                                            source,
                                        },
                                    ));
                                }
                            };
                        return Some(Ok(ScenarioTemplate {
                            frame_bound,
                            inbound_frame_form: inbound_form,
                            outbound_frame_form: outbound_form,
                            caller_principal_form: principal_form,
                            operation,
                            plan_params,
                            authority_binding: IpcPortAuthorityBinding::ControlPrincipalOnly(
                                control_binding,
                            ),
                            presence_nonce_form: None,
                            presence_receipt_form: None,
                            allowed_surface: None,
                        }));
                    }
                    IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence => {
                        let Some(pf) = principal_form.principal_form() else {
                            continue;
                        };
                        let control_binding = IpcControlPrincipalBinding {
                            installing_principal: installing_principal_for_form(fixture, pf),
                            accepted_principal_forms: BTreeSet::from([principal_form]),
                            expected_token_secret_form: principal_form.token_secret_form(),
                        };
                        for &nonce_form in declaration.accepted_presence_nonce_forms() {
                            let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                                max_ttl_millis,
                                principal_form: nonce_pf,
                                allowed_surface,
                                ..
                            } = nonce_form;
                            if nonce_pf != pf {
                                continue;
                            }
                            let Some(&receipt_form) = declaration
                                .accepted_presence_receipt_forms()
                                .iter()
                                .find(|r| {
                                    r.principal_form() == pf
                                        && r.confirmation_surface() == allowed_surface
                                })
                            else {
                                continue;
                            };
                            let plan_params = match IpcPlanParameters::try_new(
                                IpcPlanParametersConstructorParams {
                                    endpoint_label: endpoint_label.clone(),
                                    frame_bound,
                                    allowed_operations: matching_ops,
                                    max_caller_authority_tier: tier,
                                    required_presence_surfaces: BTreeSet::from([allowed_surface]),
                                    presence_ttl_millis: Some(max_ttl_millis),
                                    request_deadline_millis: PORT_CONTRACT_DEADLINE_MILLIS,
                                },
                            ) {
                                Ok(plan) => plan,
                                Err(source) => {
                                    return Some(Err(
                                        IpcPortContractViolation::ScenarioFixtureEncoding {
                                            state,
                                            source,
                                        },
                                    ));
                                }
                            };
                            return Some(Ok(ScenarioTemplate {
                                frame_bound,
                                inbound_frame_form: inbound_form,
                                outbound_frame_form: outbound_form,
                                caller_principal_form: principal_form,
                                operation,
                                plan_params,
                                authority_binding:
                                    IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                                        IpcPresenceEscalationBinding {
                                            control_binding,
                                            accepted_presence_nonce_forms: BTreeSet::from([
                                                nonce_form,
                                            ]),
                                            emitted_presence_receipt_forms: BTreeSet::from([
                                                receipt_form,
                                            ]),
                                        },
                                    ),
                                presence_nonce_form: Some(nonce_form),
                                presence_receipt_form: Some(receipt_form),
                                allowed_surface: Some(allowed_surface),
                            }));
                        }
                    }
                }
            }
        }
    }

    None
}

pub(super) fn find_baseline_template(
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
    state: IpcSubstituteServiceState,
) -> ScenarioTemplateResult {
    select_template_matching(declaration, fixture, state, |_, _| true).unwrap_or(Err(
        IpcPortContractViolation::ScenarioFixtureEncoding {
            state,
            source: IpcDeclarationError::EmptyOperationSet,
        },
    ))
}

pub(super) fn find_peer_creds_template(
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
) -> OptionalScenarioTemplateResult {
    select_template_matching(
        declaration,
        fixture,
        IpcSubstituteServiceState::PeerCredentialsRejected,
        |principal_form, _| {
            principal_form.auth_mechanism() == IpcPrincipalAuthMechanism::OsPeerCredentials
        },
    )
}

pub(super) fn find_presence_template(
    declaration: &IpcMemberDeclaration,
    fixture: &IpcContractFixturePayload,
) -> OptionalScenarioTemplateResult {
    select_template_matching(
        declaration,
        fixture,
        IpcSubstituteServiceState::PresencePromptRejected,
        |_, outbound_form| {
            outbound_form.authority_tier()
                == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
        },
    )
}

fn build_caller_principal_product(
    template: &ScenarioTemplate,
    fixture: &IpcContractFixturePayload,
    state: IpcSubstituteServiceState,
) -> BuiltCallerPrincipalResult {
    let tier = template.inbound_frame_form.authority_tier();
    let (principal, auth_token) = match template.caller_principal_form {
        IpcControlPrincipalFormDescriptor::PackageCallerOnly => (None, None),
        IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds { principal_form, .. } => (
            Some(installing_principal_for_form(fixture, principal_form)),
            None,
        ),
        IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
            principal_form,
            token_secret_form,
            ..
        } => {
            let token = fixture
                .control_auth_tokens
                .get(&token_secret_form)
                .cloned()
                .ok_or(IpcPortContractViolation::ScenarioFixtureEncoding {
                    state,
                    source: IpcDeclarationError::MissingAuthTokenForTokenFile,
                })?;
            (
                Some(installing_principal_for_form(fixture, principal_form)),
                Some(token),
            )
        }
    };
    let product = IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
        form_descriptor: template.caller_principal_form,
        view: IpcControlPrincipalView {
            authority_tier: tier,
            auth_mechanism: template.caller_principal_form.auth_mechanism(),
            principal: principal.clone(),
            auth_token,
        },
    })
    .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
    Ok(BuiltCallerPrincipal {
        product,
        installing_principal: principal,
    })
}

pub(super) fn build_scenario_call(
    declaration: &IpcMemberDeclaration,
    template: &ScenarioTemplate,
    fixture: &IpcContractFixturePayload,
    state: IpcSubstituteServiceState,
    tag_byte: u8,
) -> BuiltScenarioCallResult {
    let correlation_id = [tag_byte; CORRELATION_ID_BYTE_LENGTH];
    let stage_identity_digest = [tag_byte ^ 0x5A_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
    let issued_at = fixture
        .observed_at_unix_millis
        .saturating_sub(PORT_CONTRACT_ISSUED_OFFSET_MILLIS)
        .max(MIN_ISSUED_AT_UNIX_MILLIS);
    let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id,
        stage_identity_digest,
        issued_at_unix_millis: issued_at,
    })
    .map_err(|err| IpcPortContractViolation::ScenarioFixtureEncoding {
        state,
        source: IpcDeclarationError::IdempotencyPrimitive(err),
    })?;

    let frame_key = template
        .inbound_frame_form
        .requires_idempotency_key()
        .then_some(idempotency_key);
    let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: template.inbound_frame_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: template.operation,
            correlation_id,
            idempotency_key: frame_key,
            payload_body: b"port-contract-req".to_vec(),
        },
    })
    .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;

    let dispatched_caller = build_caller_principal_product(template, fixture, state)?;
    let dispatched_principal = dispatched_caller.product;
    let installing_principal = dispatched_caller.installing_principal;
    let expected_principal = build_caller_principal_product(template, fixture, state)?.product;

    let (dispatched_nonce, expected_nonce, nonce_view) = if let Some(
        nonce_form @ IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
            nonce_byte_length,
            max_ttl_millis,
            principal_form,
            allowed_surface,
        },
    ) = template.presence_nonce_form
    {
        let expires_at = issued_at.checked_add(max_ttl_millis).ok_or(
            IpcPortContractViolation::ScenarioFixtureEncoding {
                state,
                source: IpcDeclarationError::ArithmeticOverflow,
            },
        )?;
        let mut nonce_bytes = vec![tag_byte; nonce_byte_length];
        if let Some(first) = nonce_bytes.first_mut() {
            *first = tag_byte.saturating_add(1_u8).max(1_u8);
        }
        let view = PresenceNonceView {
            operation: template.operation,
            correlation_id,
            principal: installing_principal_for_form(fixture, principal_form),
            allowed_surface,
            issued_at_unix_millis: issued_at,
            expires_at_unix_millis: expires_at,
            nonce_bytes,
        };
        let n1 = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: view.clone(),
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
        let n2 = SingleUsePresenceNonce::try_new(SingleUsePresenceNonceConstructorParams {
            form_descriptor: nonce_form,
            view: view.clone(),
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
        (Some(n1), Some(n2), Some(view))
    } else {
        (None, None, None)
    };

    let digest_key = fixture.fingerprint_digest_key.expose_secret_bytes();
    let p_digest = dispatched_principal
        .keyed_digest(IpcProductKeyedDigestParams {
            secret: &fixture.fingerprint_digest_key,
            digest_key,
            context: &[],
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;
    let mut secret_digests = vec![p_digest];
    let nonce_digest = if let Some(ref nonce) = dispatched_nonce {
        let d = nonce
            .keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key,
                context: &[],
            })
            .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding {
                state,
                source,
            })?;
        secret_digests.push(d);
        Some(d)
    } else {
        None
    };
    let input_fingerprint = inbound_frame
        .input_fingerprint(IpcFrameFingerprintParams {
            digest_key,
            secret_digests: &secret_digests,
        })
        .map_err(|source| IpcPortContractViolation::ScenarioFixtureEncoding { state, source })?;

    let call_params = IpcCallParams {
        identifier: declaration.member_id(),
        port_params: IpcPortParams {
            plan_params: template.plan_params.clone(),
            authority_binding: template.authority_binding.clone(),
            accepted_inbound_frame_forms: BTreeSet::from([template.inbound_frame_form]),
            emitted_outbound_frame_forms: BTreeSet::from([template.outbound_frame_form]),
        },
    };
    let inbound_frame_copy = inbound_frame.clone();
    let call_payload = IpcCallPayload {
        idempotency_key,
        input_fingerprint,
        observed_at_unix_millis: fixture.observed_at_unix_millis,
        input: IpcInput {
            inbound_frame,
            caller_principal: dispatched_principal,
            presence_nonce: dispatched_nonce,
        },
    };

    Ok(BuiltScenarioCall {
        call_params,
        call_payload,
        expected_principal,
        expected_nonce,
        operation: template.operation,
        correlation_id,
        idempotency_key,
        input_fingerprint,
        inbound_frame_copy,
        nonce_view,
        nonce_digest,
        installing_principal,
    })
}
