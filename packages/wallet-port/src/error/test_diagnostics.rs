//! Unit tests for secret-safe `Display` and `Debug` formatting and `std::error::Error::source` chains in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonceConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountIdConstructorParamsOverrides, WalletDeclarationError, WalletIdentifier,
    WalletInputSlot, WalletOperationKind, WalletOutputSlot, WalletPresenceTicketPolicy,
    WalletSigningProtocol, build_caip10_account_id,
};

use super::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParamsOverrides, PostCustodyWalletDisposition,
    RecoverableMemberWalletErrorParamsOverrides, ReplayedWalletFailureErrorParamsOverrides,
    SampleWalletMemberError, WalletAccessScopeRefusal, WalletDisposition, WalletError,
    WalletErrorConstructorParamsOverrides, WalletErrorDomain,
    WalletErrorInvariantErrorConstructorParamsOverrides, WalletErrorValidationReason,
    WalletRefusedSlot, WalletSecretIsolationRefusal, build_live_wallet_refusal_error_params,
    build_recoverable_member_wallet_error_params, build_replayed_wallet_failure_error_params,
    build_sample_wallet_member_error, build_wallet_error, build_wallet_error_invariant_error,
};

/// Covers: IW-07, XA-04, BS32, BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG
/// Contract: Display and Debug on WalletError, WalletErrorValidationReason, and WalletErrorInvariantError render closed identifiers and form descriptors while omitting raw single-use ticket bytes.
/// Arrange: WalletError covering all 13 live refusal details (plus Operation/Output slots, InvalidPresenceTicket Some/None, UnexpectedTransportAuthToken, Chain/Account/Action scope variants, and None intent nonce), ReplayedFailure, MemberSource, a sentinel presence ticket, all 4 WalletErrorValidationReason variants, and WalletErrorInvariantError.
/// Act: format Display and Debug strings on each error.
/// Assert: formatted output includes capability, disposition, member, recovery action, and form-descriptor metadata and never contains sentinel payload bytes.
#[test]
fn diagnostics_display_and_debug_render_closed_identifiers_without_leaking_ticket_bytes() {
    // Arrange
    let sentinel = "SENSITIVE_TICKET_MARKER_9876543210";
    let sentinel_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: sentinel.len(),
    };
    let base_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let base_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(base_chain.clone()),
        principal: None,
    });
    let pq_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(pq_chain.clone()),
        principal: None,
    });
    let target_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x33_u8; 20]),
            }),
        )),
    });
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(7),
        ..IntentNonceConstructorParamsOverrides::default()
    });
    let chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides::default());
    let details = vec![
        LiveWalletRefusalDetail::ReceiptFormRefusal {
            refused_slot: WalletRefusedSlot::Input {
                slot: WalletInputSlot::SigningRequest,
            },
        },
        LiveWalletRefusalDetail::UnselectedIdentifier {
            identifier: WalletIdentifier::WalletConnect,
        },
        LiveWalletRefusalDetail::LiveLeaseConflict,
        LiveWalletRefusalDetail::KeyPayloadMismatch,
        LiveWalletRefusalDetail::AlreadyClaimedSingleUseOutput,
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                material_kind: SecretMaterialKind::HolderSeed,
                custody_class: SecretCustodyClass::CustodyProtected,
            },
        },
        LiveWalletRefusalDetail::DeclarationValidation {
            error: Box::new(WalletDeclarationError::EmptyProductEncoding),
        },
        LiveWalletRefusalDetail::NamespaceOrProtocol {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
            protocol: WalletSigningProtocol::ChainPqCtSignIntent,
        },
        LiveWalletRefusalDetail::ChainOrAccountMismatch {
            expected_chain_id: Box::new(base_chain.clone()),
            actual_chain_id: Box::new(pq_chain),
            expected_account: Box::new(base_account.clone()),
            actual_account: Box::new(pq_account),
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::TargetContract {
                target_contract: Box::new(target_contract),
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        LiveWalletRefusalDetail::SignerAuthority {
            action_kind: IntentActionKind::RotatePqKeyCommitment,
            actual_scheme: SignatureSchemeId::Ed25519,
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            signer_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
        },
        LiveWalletRefusalDetail::UserPromptRejected {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            target_chain_id: Box::new(base_chain),
            signer_account: Box::new(base_account),
            intent_nonce: Some(nonce),
        },
        LiveWalletRefusalDetail::EmittedSignedIntentForm {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: Some(SignedIntentFormDescriptor::EvmEip712),
        },
        LiveWalletRefusalDetail::ReceiptFormRefusal {
            refused_slot: WalletRefusedSlot::Operation {
                received: WalletOperationKind::InspectActiveSession,
            },
        },
        LiveWalletRefusalDetail::ReceiptFormRefusal {
            refused_slot: WalletRefusedSlot::Output {
                slot: WalletOutputSlot::SignedIntent,
            },
        },
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                actual_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 32,
                }),
            },
        },
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                actual_form: None,
            },
        },
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::UnexpectedTransportAuthToken {
                actual_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            },
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::Chain {
                chain_id: Box::new(chain_id.clone()),
            },
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::Account {
                account: Box::new(account.clone()),
            },
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::Action {
                action_kind: IntentActionKind::Mint,
            },
        },
        LiveWalletRefusalDetail::UserPromptRejected {
            operation: WalletOperationKind::InspectActiveSession,
            target_chain_id: Box::new(chain_id),
            signer_account: Box::new(account),
            intent_nonce: None,
        },
    ];
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = WalletError::from_replayed_failure(build_replayed_wallet_failure_error_params(
        ReplayedWalletFailureErrorParamsOverrides {
            outcome: Some(Box::new(outcome)),
            ..ReplayedWalletFailureErrorParamsOverrides::default()
        },
    ));
    let member_err =
        WalletError::from_recoverable_member_error(build_recoverable_member_wallet_error_params(
            build_sample_wallet_member_error(Default::default()),
            RecoverableMemberWalletErrorParamsOverrides {
                unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(sentinel_form),
                        material: Some(SingleUseMaterial::Public(sentinel.as_bytes().to_vec())),
                    },
                ))),
                ..RecoverableMemberWalletErrorParamsOverrides::default()
            },
        ));
    let reasons = [
        WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::RecoveryAction,
            unrecognized_name: String::from("bad_action"),
        },
        WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
            disposition: PostCustodyWalletDisposition::SettledPostEffect,
        },
        WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
        WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
            disposition: WalletDisposition::AmbiguousInFlightFailure,
        },
    ];

    // Act
    let live_rendered: Vec<(String, String)> = details
        .into_iter()
        .map(|detail| {
            let err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
                LiveWalletRefusalErrorParamsOverrides {
                    detail: Some(detail),
                    unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(sentinel_form),
                            material: Some(SingleUseMaterial::Public(sentinel.as_bytes().to_vec())),
                        },
                    ))),
                    ..LiveWalletRefusalErrorParamsOverrides::default()
                },
            ));
            (err.to_string(), format!("{err:?}"))
        })
        .collect();
    let replayed_display = replayed.to_string();
    let member_display = member_err.to_string();
    let member_debug = format!("{member_err:?}");
    let invariant_rendered: Vec<(String, String, String)> = reasons
        .into_iter()
        .map(|reason| {
            let reason_text = reason.to_string();
            let inv = build_wallet_error_invariant_error(
                WalletErrorInvariantErrorConstructorParamsOverrides {
                    reason: Some(reason),
                    unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(sentinel_form),
                            material: Some(SingleUseMaterial::Public(sentinel.as_bytes().to_vec())),
                        },
                    ))),
                },
            );
            (reason_text, inv.to_string(), format!("{inv:?}"))
        })
        .collect();

    // Assert
    for (display_out, debug_out) in live_rendered {
        assert!(!display_out.contains(sentinel));
        assert!(!debug_out.contains(sentinel));
        assert!(display_out.contains("value_refusal"));
        assert!(display_out.contains("wallet_receipt_and_isolation_gate"));
        assert!(display_out.contains("eip1193"));
        assert!(display_out.contains("correct_request_or_access_scope"));
        assert!(display_out.contains("presence_confirmation_nonce"));
    }
    assert!(replayed_display.contains("replayed_failure"));
    assert!(member_display.contains("member_source"));
    assert!(!member_display.contains(sentinel));
    assert!(!member_debug.contains(sentinel));
    for (reason_text, inv_display, inv_debug) in invariant_rendered {
        assert!(!reason_text.is_empty());
        assert!(!inv_display.contains(sentinel));
        assert!(!inv_debug.contains(sentinel));
        assert!(inv_display.contains("presence_confirmation_nonce"));
    }
} // diagnostics_display_and_debug_render_closed_identifiers_without_leaking_ticket_bytes

/// Covers: IW-07, XA-04, BRANCH-STD-ERROR-SOURCE-CHAIN
/// Contract: std::error::Error::source returns Some on MemberSource, DeclarationValidation, and WalletErrorInvariantError, and None on all pure data WalletRefusalDetail variants and all WalletErrorValidationReason variants.
/// Arrange: MemberSource WalletError, DeclarationValidation WalletError, all other 12 live refusal variants, ReplayedFailure, all 4 WalletErrorValidationReason variants, and WalletErrorInvariantError.
/// Act: evaluate std::error::Error::source on each value.
/// Assert: MemberSource, DeclarationValidation, and WalletErrorInvariantError return Some downcasting to the exact underlying error, while all data-only refusals and validation reasons return None.
#[test]
fn std_error_source_chain_links_member_declaration_and_invariant_errors_only() {
    // Arrange
    let member_err = build_wallet_error(WalletErrorConstructorParamsOverrides::default());
    let decl_err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
        LiveWalletRefusalErrorParamsOverrides {
            detail: Some(LiveWalletRefusalDetail::DeclarationValidation {
                error: Box::new(WalletDeclarationError::EmptyProductEncoding),
            }),
            ..LiveWalletRefusalErrorParamsOverrides::default()
        },
    ));
    let base_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let base_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(base_chain.clone()),
        principal: None,
    });
    let pq_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(pq_chain.clone()),
        principal: None,
    });
    let target_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x33_u8; 20]),
            }),
        )),
    });
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(7),
        ..IntentNonceConstructorParamsOverrides::default()
    });
    let all_live_details = [
        LiveWalletRefusalDetail::ReceiptFormRefusal {
            refused_slot: WalletRefusedSlot::Input {
                slot: WalletInputSlot::SigningRequest,
            },
        },
        LiveWalletRefusalDetail::UnselectedIdentifier {
            identifier: WalletIdentifier::WalletConnect,
        },
        LiveWalletRefusalDetail::LiveLeaseConflict,
        LiveWalletRefusalDetail::KeyPayloadMismatch,
        LiveWalletRefusalDetail::AlreadyClaimedSingleUseOutput,
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                material_kind: SecretMaterialKind::HolderSeed,
                custody_class: SecretCustodyClass::CustodyProtected,
            },
        },
        LiveWalletRefusalDetail::DeclarationValidation {
            error: Box::new(WalletDeclarationError::EmptyProductEncoding),
        },
        LiveWalletRefusalDetail::NamespaceOrProtocol {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
            protocol: WalletSigningProtocol::ChainPqCtSignIntent,
        },
        LiveWalletRefusalDetail::ChainOrAccountMismatch {
            expected_chain_id: Box::new(base_chain.clone()),
            actual_chain_id: Box::new(pq_chain),
            expected_account: Box::new(base_account.clone()),
            actual_account: Box::new(pq_account),
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::TargetContract {
                target_contract: Box::new(target_contract),
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        LiveWalletRefusalDetail::SignerAuthority {
            action_kind: IntentActionKind::RotatePqKeyCommitment,
            actual_scheme: SignatureSchemeId::Ed25519,
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            signer_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
        },
        LiveWalletRefusalDetail::UserPromptRejected {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            target_chain_id: Box::new(base_chain),
            signer_account: Box::new(base_account),
            intent_nonce: Some(nonce),
        },
        LiveWalletRefusalDetail::EmittedSignedIntentForm {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: Some(SignedIntentFormDescriptor::EvmEip712),
        },
    ];
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = WalletError::from_replayed_failure(build_replayed_wallet_failure_error_params(
        ReplayedWalletFailureErrorParamsOverrides {
            outcome: Some(Box::new(outcome)),
            ..ReplayedWalletFailureErrorParamsOverrides::default()
        },
    ));
    let invariant_err = build_wallet_error_invariant_error(Default::default());
    let reasons = [
        WalletErrorValidationReason::UnknownIdentifierName {
            domain: WalletErrorDomain::Domain,
            unrecognized_name: String::from("x"),
        },
        WalletErrorValidationReason::SingleUseTicketForbiddenOnPostCustodyDisposition {
            disposition: PostCustodyWalletDisposition::SettledPostEffect,
        },
        WalletErrorValidationReason::SingleUseTicketForbiddenOnReplayedFailure,
        WalletErrorValidationReason::InvalidDispositionForReplayedFailure {
            disposition: WalletDisposition::PreEffectFailure,
        },
    ];

    // Act
    let member_source = member_err
        .source()
        .and_then(|s| s.downcast_ref::<SampleWalletMemberError>());
    let decl_source = decl_err
        .source()
        .and_then(|s| s.downcast_ref::<WalletDeclarationError>());
    let live_source_flags: Vec<(bool, bool)> = all_live_details
        .into_iter()
        .map(|live| {
            let expects_source =
                matches!(live, LiveWalletRefusalDetail::DeclarationValidation { .. });
            let err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
                LiveWalletRefusalErrorParamsOverrides {
                    detail: Some(live),
                    ..LiveWalletRefusalErrorParamsOverrides::default()
                },
            ));
            (err.source().is_some(), expects_source)
        })
        .collect();
    let replayed_source_none = replayed.source().is_none();
    let reason_sources_none: Vec<bool> = reasons.iter().map(|r| r.source().is_none()).collect();
    let invariant_source = invariant_err
        .source()
        .and_then(|s| s.downcast_ref::<WalletErrorValidationReason>());

    // Assert
    assert_eq!(
        member_source,
        Some(&build_sample_wallet_member_error(Default::default()))
    );
    assert_eq!(
        decl_source,
        Some(&WalletDeclarationError::EmptyProductEncoding)
    );
    for (actual, expected) in live_source_flags {
        assert_eq!(actual, expected);
    }
    assert!(replayed_source_none);
    for is_none in reason_sources_none {
        assert!(is_none);
    }
    assert_eq!(invariant_source, Some(invariant_err.reason()));
} // std_error_source_chain_links_member_declaration_and_invariant_errors_only
