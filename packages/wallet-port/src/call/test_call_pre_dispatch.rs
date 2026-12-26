//! Unit tests covering pre-dispatch refusal branches of [`super::call_wallet`]: unselected member, declaration key mismatch, and `IW-07` secret/single-use isolation.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUsePayloadKind,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    WalletDeclarationError, WalletIdentifier, WalletInput,
    WalletMemberDeclarationConstructorParamsOverrides, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningProtocol, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParams, build_wallet_execution_context,
    build_wallet_member_declaration, build_wallet_session_binding,
};
use crate::error::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParams, RecoverableWalletDisposition,
    WalletError, WalletFailedCapability, WalletRecoveryAction, WalletSecretIsolationRefusal,
};
use crate::port::WalletInvocationEnvelope;

use super::call_wallet;
use super::interface::{
    WalletCallDeps, WalletCallParams, WalletCallPayload, WalletRegisteredMember,
};
use super::mock::{WalletCallParamsOverrides, build_wallet_call_params};
use super::test_fixtures::{
    canonical_eip1193_declaration, canonical_walletconnect_chain_pq_declaration,
    signing_request_for_base, single_member_deps,
};
use super::test_harness::{TestPortBehavior, TestWalletPort, make_presence_ticket, poll_ready};

fn secret_form_for_kind(kind: SecretMaterialKind) -> SecretFormDescriptor {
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

/// Covers: IW-07@v4, BS32@v4, BRANCH-UNSELECTED-MEMBER@v3
/// Contract: call_wallet refuses an unconfigured WalletIdentifier with ValueRefusal, MemberDispatch, SelectConfiguredMember, UnselectedIdentifier, and returns the inbound SingleUseWrapper intact by move.
/// Arrange: empty WalletCallDeps (local-custody profile), Eip1193 WalletCallParams, and Fresh payload carrying a PresenceConfirmationNonce ticket.
/// Act: invoke call_wallet and recover unconsumed_presence_ticket from the returned WalletError.
/// Assert: whole-error equality matches expected ValueRefusal UnselectedIdentifier and recovered ticket equals expected bytes.
#[test]
fn call_wallet_refuses_unselected_member_and_returns_ticket_intact() {
    // Arrange
    let deps = WalletCallDeps {
        members: BTreeMap::new(),
    };
    let params = build_wallet_call_params(WalletCallParamsOverrides::default());
    let ticket_bytes = b"UNSELECTED_TICKET";
    let expected_ticket = make_presence_ticket(ticket_bytes);
    let payload = WalletCallPayload {
        execution_context: build_wallet_execution_context(Default::default()),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(1)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: Some(make_presence_ticket(ticket_bytes)),
            session_auth_token: None,
        }),
    };
    let expected_error = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::MemberDispatch,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::SelectConfiguredMember,
        detail: LiveWalletRefusalDetail::UnselectedIdentifier {
            identifier: WalletIdentifier::Eip1193,
        },
        unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
    });

    // Act
    let actual_error = poll_ready(call_wallet(&deps, params, payload))
        .expect_err("unselected member must fail closed");

    // Assert
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.into_unconsumed_presence_ticket(),
        Some(expected_ticket)
    );
} // call_wallet_refuses_unselected_member_and_returns_ticket_intact

/// Covers: IW-07@v4, BS32@v4, BRANCH-MEMBER-DECLARATION-KEY-MISMATCH@v3
/// Contract: call_wallet refuses a miskeyed WalletRegisteredMember whose declaration.member_id() disagrees with params.identifier, returning DeclarationScopeMemberMismatch and moving presence_ticket intact.
/// Arrange: WalletCallDeps mapping Eip1193 to a WalletConnect declaration and a Fresh payload carrying a presence ticket.
/// Act: invoke call_wallet for Eip1193 and extract unconsumed_presence_ticket.
/// Assert: whole-error equality matches DeclarationScopeMemberMismatch { declared_member: WalletConnect, scope_member: Eip1193 } and recovered ticket matches expected_ticket.
#[test]
fn call_wallet_refuses_member_declaration_key_mismatch_with_ticket_recovery() {
    // Arrange
    let wc_decl = canonical_walletconnect_chain_pq_declaration(
        WalletSessionAuthPolicy::NoTransportAuthSecret,
    );
    let deps = WalletCallDeps {
        members: BTreeMap::from([(
            WalletIdentifier::Eip1193,
            WalletRegisteredMember {
                declaration: wc_decl,
                port: TestWalletPort::handle(
                    WalletIdentifier::WalletConnect,
                    TestPortBehavior::Conformant,
                ),
            },
        )]),
    };
    let params = build_wallet_call_params(WalletCallParamsOverrides::default());
    let ticket_bytes = b"KEY_MISMATCH_TKT";
    let expected_ticket = make_presence_ticket(ticket_bytes);
    let payload = WalletCallPayload {
        execution_context: build_wallet_execution_context(Default::default()),
        envelope: WalletInvocationEnvelope::Fresh(WalletInput {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            session_binding: build_wallet_session_binding(Default::default()),
            signing_request: Some(signing_request_for_base(2)),
            signer_key_commitment: None,
            pq_rotation_anchor: None,
            presence_ticket: Some(make_presence_ticket(ticket_bytes)),
            session_auth_token: None,
        }),
    };
    let expected_error = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
        disposition: RecoverableWalletDisposition::ValueRefusal,
        failed_capability: WalletFailedCapability::MemberDispatch,
        member_id: Some(WalletIdentifier::Eip1193),
        recovery_action: WalletRecoveryAction::SelectConfiguredMember,
        detail: LiveWalletRefusalDetail::DeclarationValidation {
            error: Box::new(WalletDeclarationError::DeclarationScopeMemberMismatch {
                declared_member: WalletIdentifier::WalletConnect,
                scope_member: WalletIdentifier::Eip1193,
            }),
        },
        unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
    });

    // Act
    let actual_error = poll_ready(call_wallet(&deps, params, payload))
        .expect_err("miskeyed member declaration must fail closed");

    // Assert
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.into_unconsumed_presence_ticket(),
        Some(expected_ticket)
    );
} // call_wallet_refuses_member_declaration_key_mismatch_with_ticket_recovery

/// Covers: IW-07@v4, BRANCH-PRE-DISPATCH-SECRET-ISOLATION-REFUSED@v3
/// Contract: call_wallet enforces IW-07 isolation ahead of port invocation across every forbidden SecretMaterialKind, secret-backed or non-nonce SingleUseWrapper, mandatory-ticket absence, unaccepted ticket payload kind, and disallowed VerificationSecret transport token while preserving any inbound presence_ticket by move.
/// Arrange: Eip1193 member declaration under NoTransportAuthSecret and cases covering all 15 forbidden SecretMaterialKinds, secret-backed SingleUseWrapper, non-PresenceConfirmationNonce public SingleUseWrapper, missing mandatory ticket, member-unaccepted Public ticket kind, and disallowed VerificationSecret token.
/// Act: invoke call_wallet across each case and inspect the returned WalletError and recovered SingleUseWrapper.
/// Assert: every case returns ValueRefusal, ReceiptAndIsolationGate, CorrectRequestOrAccessScope, exact WalletSecretIsolationRefusal variant, and intact moved SingleUseWrapper.
#[test]
fn call_wallet_enforces_pre_dispatch_secret_and_single_use_isolation() {
    // Arrange
    let declaration = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let deps = single_member_deps(declaration.clone(), TestPortBehavior::Conformant);
    let base_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::InspectActiveSession,
        target_chain_id: declaration
            .access_scope()
            .allowed_chains()
            .iter()
            .next()
            .expect("chain")
            .clone(),
        expected_signing_protocol: WalletSigningProtocol::Eip712TypedDataV4,
        expected_session_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
        expected_signing_request_form: None,
        expected_signer_account: declaration
            .access_scope()
            .allowed_accounts()
            .iter()
            .next()
            .expect("account")
            .clone(),
        allowed_target_contracts: declaration.access_scope().allowed_contracts().clone(),
        allowed_actions: BTreeSet::from([IntentActionKind::Lock]),
        allowed_signing_schemes: BTreeSet::from([SignatureSchemeId::Secp256k1]),
        pq_anchor_requirement: WalletPqAnchorRequirement::NotRequired,
        presence_ticket_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
        session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
        call_bounds: declaration.call_bounds(),
    })
    .expect("valid base plan");
    let params = WalletCallParams {
        identifier: WalletIdentifier::Eip1193,
        plan_params: base_plan.clone(),
    };
    let ticket_bytes = b"ISO_TICKET_BYTES";
    let secret_ticket_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::ProtocolWitness {
            declared_byte_length: 16,
        },
    };
    let make_secret_ticket = || {
        let s = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 16,
            },
            secret_bytes: vec![0x3C_u8; 16],
        })
        .expect("secret builds");
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: secret_ticket_form,
            material: SingleUseMaterial::Secret(s),
        })
        .expect("secret single-use builds")
    };
    let wrong_public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let make_wrong_public_ticket = || {
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: wrong_public_form,
            material: SingleUseMaterial::Public(vec![0x5D_u8; 16]),
        })
        .expect("public single-use builds")
    };
    let mandatory_plan = WalletStagePlanParams::try_new(WalletStagePlanParamsConstructorParams {
        operation: WalletOperationKind::InspectActiveSession,
        target_chain_id: base_plan.target_chain_id().clone(),
        expected_signing_protocol: base_plan.expected_signing_protocol(),
        expected_session_form: base_plan.expected_session_form(),
        expected_signing_request_form: None,
        expected_signer_account: base_plan.expected_signer_account().clone(),
        allowed_target_contracts: base_plan.allowed_target_contracts().clone(),
        allowed_actions: base_plan.allowed_actions().clone(),
        allowed_signing_schemes: base_plan.allowed_signing_schemes().clone(),
        pq_anchor_requirement: base_plan.pq_anchor_requirement(),
        presence_ticket_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
        session_auth_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
        call_bounds: base_plan.call_bounds(),
    })
    .expect("mandatory plan builds");
    let verify_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let verify_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: verify_form,
        secret_bytes: vec![0x99_u8; 16],
    })
    .expect("verification secret builds");
    let no_ticket_decl =
        build_wallet_member_declaration(WalletMemberDeclarationConstructorParamsOverrides {
            accepted_presence_ticket_payload_kinds: Some(BTreeSet::<SingleUsePayloadKind>::new()),
            ..Default::default()
        });
    let no_ticket_deps = single_member_deps(no_ticket_decl, TestPortBehavior::Conformant);

    // Act
    let forbidden_secret_errs: Vec<(SecretMaterialKind, WalletError)> = SecretMaterialKind::ALL
        .into_iter()
        .filter(|&kind| kind != SecretMaterialKind::VerificationSecret)
        .map(|kind| {
            let form = secret_form_for_kind(kind);
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: form,
                secret_bytes: vec![0xA1_u8; 16],
            })
            .expect("secret builds");
            let payload = WalletCallPayload {
                execution_context: build_wallet_execution_context(Default::default()),
                envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                    operation: WalletOperationKind::InspectActiveSession,
                    session_binding: build_wallet_session_binding(Default::default()),
                    signing_request: None,
                    signer_key_commitment: None,
                    pq_rotation_anchor: None,
                    presence_ticket: Some(make_presence_ticket(ticket_bytes)),
                    session_auth_token: Some(secret),
                }),
            };
            let err = poll_ready(call_wallet(&deps, params.clone(), payload))
                .expect_err("forbidden secret must fail closed");
            (kind, err)
        })
        .collect();
    let secret_ticket_err = poll_ready(call_wallet(
        &deps,
        params.clone(),
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_secret_ticket()),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("secret-backed SingleUseWrapper must be refused");
    let wrong_public_err = poll_ready(call_wallet(
        &deps,
        params.clone(),
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_wrong_public_ticket()),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("non-PresenceConfirmationNonce public ticket must be refused");
    let missing_ticket_err = poll_ready(call_wallet(
        &deps,
        WalletCallParams {
            identifier: WalletIdentifier::Eip1193,
            plan_params: mandatory_plan,
        },
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: None,
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("missing mandatory presence ticket must fail closed");
    let disallowed_auth_err = poll_ready(call_wallet(
        &deps,
        params,
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::InspectActiveSession,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: None,
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_presence_ticket(ticket_bytes)),
                session_auth_token: Some(verify_secret),
            }),
        },
    ))
    .expect_err("VerificationSecret under NoTransportAuthSecret must fail closed");
    let payload_not_accepted_err = poll_ready(call_wallet(
        &no_ticket_deps,
        build_wallet_call_params(WalletCallParamsOverrides::default()),
        WalletCallPayload {
            execution_context: build_wallet_execution_context(Default::default()),
            envelope: WalletInvocationEnvelope::Fresh(WalletInput {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                session_binding: build_wallet_session_binding(Default::default()),
                signing_request: Some(signing_request_for_base(3)),
                signer_key_commitment: None,
                pq_rotation_anchor: None,
                presence_ticket: Some(make_presence_ticket(ticket_bytes)),
                session_auth_token: None,
            }),
        },
    ))
    .expect_err("unaccepted presence ticket payload kind must fail closed");

    // Assert
    assert_eq!(forbidden_secret_errs.len(), 15);
    for (kind, err) in forbidden_secret_errs {
        let expected = WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind: kind,
                    custody_class: kind.custody_class(),
                },
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
        });
        assert_eq!(err, expected);
        assert_eq!(
            err.into_unconsumed_presence_ticket(),
            Some(make_presence_ticket(ticket_bytes))
        );
    }

    assert_eq!(
        secret_ticket_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: Some(secret_ticket_form),
                },
            },
            unconsumed_presence_ticket: Some(make_secret_ticket()),
        })
    );
    assert_eq!(
        secret_ticket_err.into_unconsumed_presence_ticket(),
        Some(make_secret_ticket())
    );

    assert_eq!(
        wrong_public_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: Some(wrong_public_form),
                },
            },
            unconsumed_presence_ticket: Some(make_wrong_public_ticket()),
        })
    );
    assert_eq!(
        wrong_public_err.into_unconsumed_presence_ticket(),
        Some(make_wrong_public_ticket())
    );

    assert_eq!(
        missing_ticket_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                    actual_form: None,
                },
            },
            unconsumed_presence_ticket: None,
        })
    );
    assert_eq!(missing_ticket_err.into_unconsumed_presence_ticket(), None);

    assert_eq!(
        disallowed_auth_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::UnexpectedTransportAuthToken {
                    actual_form: verify_form,
                },
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
        })
    );
    assert_eq!(
        disallowed_auth_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket_bytes))
    );

    assert_eq!(
        payload_not_accepted_err,
        WalletError::from_live_refusal(LiveWalletRefusalErrorParams {
            disposition: RecoverableWalletDisposition::ValueRefusal,
            failed_capability: WalletFailedCapability::ReceiptAndIsolationGate,
            member_id: Some(WalletIdentifier::Eip1193),
            recovery_action: WalletRecoveryAction::CorrectRequestOrAccessScope,
            detail: LiveWalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                    actual_form: Some(make_presence_ticket(ticket_bytes).form_descriptor()),
                },
            },
            unconsumed_presence_ticket: Some(make_presence_ticket(ticket_bytes)),
        })
    );
    assert_eq!(
        payload_not_accepted_err.into_unconsumed_presence_ticket(),
        Some(make_presence_ticket(ticket_bytes))
    );
} // call_wallet_enforces_pre_dispatch_secret_and_single_use_isolation
