//! Synchronous consumer-contract case builders for admitted bound extremes and unaccepted closed descriptor/secret variants (`IW-07`, `BS32`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, MIN_WALLET_RPC_RESPONSE_CEILING_BYTES,
    MIN_WALLET_SIGNING_DEADLINE_MILLIS, WalletCallBounds, WalletCallBoundsConstructorParams,
    WalletExecutionContext, WalletExecutionContextConstructorParams, WalletMemberDeclaration,
    WalletOperationKind, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionBindingConstructorParamsOverrides,
    WalletSessionFormDescriptor, WalletSigningRequestConstructorParamsOverrides,
    build_wallet_execution_context, build_wallet_session_binding, build_wallet_signing_request,
};

use super::contract_fixtures::{
    build_scoped_plan_params, synthesize_scoped_pq_anchor, synthesize_scoped_session,
    synthesize_scoped_signing_request,
};
use super::contract_types::derive_case_seed;
use super::interface_contract::{
    WalletConsumerAdmittedCase, WalletConsumerContractCheck, WalletConsumerContractError,
    WalletConsumerRefusalCase, WalletConsumerRegressionCase, WalletConsumerSample,
    WalletConsumerSecretFixture, WalletConsumerTicketFixture,
};

pub(super) fn default_valid_ticket_fixture(salt: u8) -> WalletConsumerTicketFixture {
    WalletConsumerTicketFixture {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        },
        payload_bytes: vec![salt.max(1_u8); 16],
    }
}

const fn secret_form_for_kind(kind: SecretMaterialKind) -> SecretFormDescriptor {
    match kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: 16,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length: 16,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 16,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 16,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length: 16,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 16,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 16,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 16,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length: 16,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 16,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 16,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 16,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 16,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 16,
        },
    }
}

fn minimum_valid_bounds_for_namespace(
    namespace: Caip2ChainNamespace,
    ceiling: WalletCallBounds,
) -> Result<WalletCallBounds, String> {
    let min_rpc = match namespace {
        Caip2ChainNamespace::Eip155 => MIN_WALLET_RPC_RESPONSE_CEILING_BYTES,
        Caip2ChainNamespace::ChainPq => MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    };
    let rpc_bytes = min_rpc.min(ceiling.max_rpc_response_bytes());
    let deadline = MIN_WALLET_SIGNING_DEADLINE_MILLIS.min(ceiling.signing_deadline_millis());
    WalletCallBounds::try_new(WalletCallBoundsConstructorParams {
        signing_deadline_millis: deadline,
        max_rpc_response_bytes: rpc_bytes,
        max_transient_retries: 0_u8,
        initial_backoff_millis: None,
        max_backoff_millis: None,
    })
    .map_err(|err| format!("minimum valid call bounds failed: {err}"))
}

pub(super) fn build_admitted_boundary_cases(
    declaration: &WalletMemberDeclaration,
    seed: [u8; 32],
) -> Result<Vec<WalletConsumerRegressionCase>, WalletConsumerContractError> {
    let check = WalletConsumerContractCheck::AcceptedFormsAndBoundsSucceed;
    let mut out = Vec::new();
    let mut idx: u32 = 0_u32;
    let admits_ticket = declaration
        .accepted_presence_ticket_payload_kinds()
        .contains(&SingleUsePayloadKind::Public);
    for &session_form in declaration.accepted_session_forms() {
        let min_bounds = minimum_valid_bounds_for_namespace(
            session_form.caip2_namespace(),
            declaration.call_bounds(),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
        let bound_extremes = [min_bounds, declaration.call_bounds()];
        for &operation in declaration.accepted_operations() {
            for bounds in bound_extremes {
                let (plan_params, account, contract, action, scheme) =
                    build_scoped_plan_params(
                        declaration,
                        session_form,
                        operation,
                        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                        declaration.session_auth_policy(),
                        bounds,
                    )
                    .map_err(|reason| {
                        WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                    })?;
                let (session_binding, sampled_commitment) = synthesize_scoped_session(
                    derive_case_seed(seed, 0x51_u8, idx),
                    session_form,
                    &account,
                    scheme,
                )
                .map_err(|reason| {
                    WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                })?;
                let signing_request = match operation {
                    WalletOperationKind::InspectActiveSession => None,
                    WalletOperationKind::SignExplicitNonceIntent => Some(
                        synthesize_scoped_signing_request(
                            derive_case_seed(seed, 0x52_u8, idx),
                            session_form.compatible_signing_request_form(),
                            &account,
                            &contract,
                            action,
                            scheme,
                            sampled_commitment,
                        )
                        .map_err(|reason| {
                            WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                        })?,
                    ),
                };
                let pq_rotation_anchor = match plan_params.pq_anchor_requirement() {
                    WalletPqAnchorRequirement::NotRequired => None,
                    WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
                        .accepted_pq_anchor_forms()
                        .iter()
                        .next()
                        .copied()
                        .map(|form| {
                            synthesize_scoped_pq_anchor(derive_case_seed(seed, 0x53_u8, idx), form)
                        })
                        .transpose()
                        .map_err(|reason| {
                            WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                        })?,
                    WalletPqAnchorRequirement::RotationGuardedMlDsa87 => Some(
                        synthesize_scoped_pq_anchor(
                            derive_case_seed(seed, 0x53_u8, idx),
                            PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                        )
                        .map_err(|reason| {
                            WalletConsumerContractError::FixtureConstructionFailed { check, reason }
                        })?,
                    ),
                };
                out.push(WalletConsumerRegressionCase {
                    check,
                    execution_context: build_wallet_execution_context(Default::default()),
                    sample: WalletConsumerSample::AdmittedBoundaryCase(Box::new(
                        WalletConsumerAdmittedCase {
                            plan_params,
                            session_binding,
                            signing_request,
                            signer_key_commitment: None,
                            pq_rotation_anchor,
                            presence_ticket_bytes: admits_ticket.then(|| vec![0x6B_u8; 16]),
                            session_auth_bytes: (declaration.session_auth_policy()
                                == WalletSessionAuthPolicy::MemoryOnlyVerificationToken)
                                .then(|| vec![0x4C_u8; 16]),
                        },
                    )),
                });
                idx = idx.wrapping_add(1_u32);
            }
        }
    }
    Ok(out)
}

pub(super) fn build_unaccepted_descriptor_cases(
    declaration: &WalletMemberDeclaration,
    seed: [u8; 32],
) -> Result<Vec<WalletConsumerRegressionCase>, WalletConsumerContractError> {
    let check = WalletConsumerContractCheck::UnacceptedDescriptorVariantsRefused;
    let first_session_form = *declaration
        .accepted_session_forms()
        .iter()
        .next()
        .ok_or_else(|| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "declaration has no accepted session form".to_owned(),
        })?;
    let first_op = *declaration
        .accepted_operations()
        .iter()
        .next()
        .ok_or_else(|| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: "declaration has no accepted operation".to_owned(),
        })?;
    let (base_plan, base_account, base_contract, base_action, base_scheme) =
        build_scoped_plan_params(
            declaration,
            first_session_form,
            first_op,
            WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
            declaration.session_auth_policy(),
            declaration.call_bounds(),
        )
        .map_err(
            |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
        )?;
    let (valid_session, sampled_commitment) = synthesize_scoped_session(
        derive_case_seed(seed, 0x61_u8, 0_u32),
        first_session_form,
        &base_account,
        base_scheme,
    )
    .map_err(|reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason })?;
    let valid_request = match first_op {
        WalletOperationKind::InspectActiveSession => None,
        WalletOperationKind::SignExplicitNonceIntent => Some(
            synthesize_scoped_signing_request(
                derive_case_seed(seed, 0x62_u8, 0_u32),
                first_session_form.compatible_signing_request_form(),
                &base_account,
                &base_contract,
                base_action,
                base_scheme,
                sampled_commitment,
            )
            .map_err(|reason| {
                WalletConsumerContractError::FixtureConstructionFailed { check, reason }
            })?,
        ),
    };
    let valid_pq = match base_plan.pq_anchor_requirement() {
        WalletPqAnchorRequirement::NotRequired => None,
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87 => declaration
            .accepted_pq_anchor_forms()
            .iter()
            .next()
            .copied()
            .map(|f| synthesize_scoped_pq_anchor(derive_case_seed(seed, 0x63_u8, 0_u32), f))
            .transpose()
            .map_err(
                |reason| WalletConsumerContractError::FixtureConstructionFailed { check, reason },
            )?,
        WalletPqAnchorRequirement::RotationGuardedMlDsa87 => Some(
            synthesize_scoped_pq_anchor(
                derive_case_seed(seed, 0x63_u8, 0_u32),
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            )
            .map_err(|reason| {
                WalletConsumerContractError::FixtureConstructionFailed { check, reason }
            })?,
        ),
    };

    let mut out = Vec::new();
    let default_ctx = build_wallet_execution_context(Default::default());
    let base_refusal = || WalletConsumerRefusalCase {
        plan_params: base_plan.clone(),
        operation: first_op,
        session_binding: valid_session.clone(),
        signing_request: valid_request.clone(),
        signer_key_commitment: None,
        pq_rotation_anchor: valid_pq.clone(),
        presence_ticket: Some(default_valid_ticket_fixture(0x21)),
        session_auth: None,
    };

    for session_form in WalletSessionFormDescriptor::ALL {
        if !declaration.accepted_session_forms().contains(&session_form) {
            let mut case = base_refusal();
            case.session_binding =
                build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides {
                    form_descriptor: Some(session_form),
                    view: None,
                });
            out.push(WalletConsumerRegressionCase {
                check,
                execution_context: default_ctx,
                sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
            });
        }
    }

    let mut wrong_req_case = base_refusal();
    wrong_req_case.signing_request = match first_op {
        WalletOperationKind::InspectActiveSession => Some(build_wallet_signing_request(
            WalletSigningRequestConstructorParamsOverrides {
                form_descriptor: Some(first_session_form.compatible_signing_request_form()),
                view: None,
            },
        )),
        WalletOperationKind::SignExplicitNonceIntent => None,
    };
    wrong_req_case.presence_ticket = Some(default_valid_ticket_fixture(0x22));
    out.push(WalletConsumerRegressionCase {
        check,
        execution_context: default_ctx,
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(wrong_req_case)),
    });

    for hc_form in HandshakeKeyCommitmentFormDescriptor::ALL {
        if !declaration
            .accepted_signer_commitment_forms()
            .contains(&hc_form)
        {
            let mut case = base_refusal();
            case.signer_key_commitment = Some(build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(hc_form),
                    view: None,
                },
            ));
            case.presence_ticket = Some(default_valid_ticket_fixture(0x23));
            out.push(WalletConsumerRegressionCase {
                check,
                execution_context: default_ctx,
                sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
            });
        }
    }
    for pq_form in PqKeyCommitmentFormDescriptor::ALL {
        if !declaration.accepted_pq_anchor_forms().contains(&pq_form) {
            let mut case = base_refusal();
            case.pq_rotation_anchor = Some(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(pq_form),
                    view: None,
                },
            ));
            case.presence_ticket = Some(default_valid_ticket_fixture(0x24));
            out.push(WalletConsumerRegressionCase {
                check,
                execution_context: default_ctx,
                sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
            });
        }
    }

    for kind in SecretMaterialKind::ALL {
        let disallowed = kind != SecretMaterialKind::VerificationSecret
            || declaration.session_auth_policy() == WalletSessionAuthPolicy::NoTransportAuthSecret;
        if disallowed {
            let mut case = base_refusal();
            case.presence_ticket = Some(default_valid_ticket_fixture(0x25));
            case.session_auth = Some(WalletConsumerSecretFixture {
                form_descriptor: secret_form_for_kind(kind),
                secret_bytes: vec![0x9A_u8; 16],
            });
            out.push(WalletConsumerRegressionCase {
                check,
                execution_context: default_ctx,
                sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
            });
        }
    }

    let forbidden_tickets = [
        WalletConsumerTicketFixture {
            form_descriptor: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::ProtocolWitness {
                    declared_byte_length: 16,
                },
            },
            payload_bytes: vec![0x31_u8; 16],
        },
        WalletConsumerTicketFixture {
            form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 16,
            },
            payload_bytes: vec![0x32_u8; 16],
        },
    ];
    for ticket_fixture in forbidden_tickets {
        let mut case = base_refusal();
        case.presence_ticket = Some(ticket_fixture);
        out.push(WalletConsumerRegressionCase {
            check,
            execution_context: default_ctx,
            sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(case)),
        });
    }

    let comp_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaCompensation,
        correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .map_err(
        |err| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: format!("compensation key construction failed: {err}"),
        },
    )?;
    let comp_ctx = WalletExecutionContext::try_new(WalletExecutionContextConstructorParams {
        idempotency_key: comp_key,
        input_fingerprint: default_ctx.input_fingerprint(),
    })
    .map_err(
        |err| WalletConsumerContractError::FixtureConstructionFailed {
            check,
            reason: format!("compensation execution context failed: {err}"),
        },
    )?;
    let mut scope_case = base_refusal();
    scope_case.presence_ticket = Some(default_valid_ticket_fixture(0x26));
    out.push(WalletConsumerRegressionCase {
        check,
        execution_context: comp_ctx,
        sample: WalletConsumerSample::ExpectedValueRefusal(Box::new(scope_case)),
    });

    Ok(out)
}
