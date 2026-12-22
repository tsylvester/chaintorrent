//! Unit tests for secret-safe `Display` and `Debug` formatting and `std::error::Error::source` chains in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, build_principal_id};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    WalletCallBoundsConstructorParamsOverrides, WalletCrossSlotRelation, WalletDeclarationError,
    WalletIdentifier, WalletInheritedProperty, WalletInputSlot, WalletOperationKind,
    WalletOutputInheritanceRuleOverrides, WalletOutputSlot, WalletPresenceTicketPolicy,
    WalletSigningProtocol, build_caip10_account_id, build_wallet_call_bounds,
    build_wallet_output_inheritance_rule,
};

use super::{
    LiveWalletRefusalDetail, LiveWalletRefusalErrorParamsOverrides, PostCustodyWalletDisposition,
    RecoverableMemberWalletErrorParamsOverrides, ReplayedWalletFailureErrorParamsOverrides,
    SampleWalletMemberError, WalletAccessScopeRefusal, WalletCompositionContractRefusal,
    WalletDisposition, WalletError, WalletErrorConstructorParamsOverrides, WalletErrorDomain,
    WalletErrorInvariantErrorConstructorParamsOverrides, WalletErrorValidationReason,
    WalletRefusedSlot, WalletSecretIsolationRefusal, build_live_wallet_refusal_error_params,
    build_recoverable_member_wallet_error_params, build_replayed_wallet_failure_error_params,
    build_sample_wallet_member_error, build_wallet_error, build_wallet_error_invariant_error,
};

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-SECRET-SAFE-DIAGNOSTIC-DISPLAY-AND-DEBUG@v2
/// Contract: Display and Debug on WalletError, WalletErrorValidationReason, and WalletErrorInvariantError render closed identifiers, form descriptors, and WalletCompositionContractRefusal fields while omitting raw single-use ticket bytes.
/// Arrange: WalletError covering all 14 live refusal details (plus Operation/Output slots, InvalidPresenceTicket Some/None, UnexpectedTransportAuthToken, Chain/Account/Action scope variants, all 6 WalletCompositionContractRefusal variants with Some and None call-bounds backoffs, and None intent nonce), ReplayedFailure, MemberSource, a sentinel presence ticket, all 4 WalletErrorValidationReason variants, and WalletErrorInvariantError.
/// Act: format Display and Debug strings on each error.
/// Assert: formatted output includes capability, disposition, member, recovery action, form-descriptor metadata, and WalletCompositionContractRefusal canonical spellings, numeric bounds, Debug-quoted name, and wire code, and never contains sentinel payload bytes.
#[test]
fn diagnostics_display_and_debug_render_closed_identifiers_without_leaking_ticket_bytes() {
    // Arrange
    let sentinel = "SENSITIVE_TICKET_MARKER_9876543210";
    let sentinel_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: sentinel.len(),
    };
    let chain_id = build_caip2_chain_id(Default::default());
    let account = build_caip10_account_id(Default::default());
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
            expected_chain_id: Box::new(chain_id.clone()),
            actual_chain_id: Box::new(chain_id.clone()),
            expected_account: Box::new(account.clone()),
            actual_account: Box::new(account.clone()),
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::TargetContract {
                target_contract: Box::new(build_principal_id(Default::default())),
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
            target_chain_id: Box::new(chain_id.clone()),
            signer_account: Box::new(account.clone()),
            intent_nonce: Some(build_intent_nonce(Default::default())),
        },
        LiveWalletRefusalDetail::EmittedSignedIntentForm {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: Some(SignedIntentFormDescriptor::EvmEip712),
        },
        LiveWalletRefusalDetail::CompositionContract {
            violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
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
    let plan_bounds_with_retries =
        build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(45_000),
            max_rpc_response_bytes: Some(32_768),
            max_transient_retries: Some(2),
            initial_backoff_millis: Some(Some(250)),
            max_backoff_millis: Some(Some(2_000)),
        });
    let member_bounds_no_retries =
        build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
            signing_deadline_millis: Some(15_000),
            max_rpc_response_bytes: Some(16_384),
            max_transient_retries: Some(0),
            initial_backoff_millis: Some(None),
            max_backoff_millis: Some(None),
        });
    let missing_rule = build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
        output_slot: Some(WalletOutputSlot::SignedIntent),
        inherited_property: Some(WalletInheritedProperty::EmittedSignedIntentForm),
        source_input_slot: Some(WalletInputSlot::SigningRequest),
    });
    let contract_cases: Vec<(WalletCompositionContractRefusal, Vec<&'static str>)> = vec![
        (
            WalletCompositionContractRefusal::UnsupportedExecutionScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
            vec![
                "composition_contract",
                "unsupported_execution_scope",
                "saga_run",
            ],
        ),
        (
            WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
                plan_bounds: Box::new(plan_bounds_with_retries),
                member_bounds: Box::new(member_bounds_no_retries),
            },
            vec![
                "composition_contract",
                "call_bounds_exceed_member_ceiling",
                "45000",
                "32768",
                "250",
                "2000",
                "15000",
                "16384",
                "initial_backoff_millis=none",
                "max_backoff_millis=none",
            ],
        ),
        (
            WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_relation:
                    WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority,
            },
            vec![
                "composition_contract",
                "missing_required_cross_slot_relation",
                "sign_explicit_nonce_intent",
                "chainpq_and_rotation_enforce_ml_dsa_87_authority",
            ],
        ),
        (
            WalletCompositionContractRefusal::MissingOutputInheritanceRule {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_rule,
            },
            vec![
                "composition_contract",
                "missing_output_inheritance_rule",
                "sign_explicit_nonce_intent",
                "signed_intent",
                "emitted_signed_intent_form",
                "signing_request",
            ],
        ),
        (
            WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
                unrecognized_name: String::from("bad\"kind"),
            },
            vec![
                "composition_contract",
                "unknown_acceptance_refusal_kind_name",
                "\"bad\\\"kind\"",
            ],
        ),
        (
            WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode {
                wire_code: 254,
            },
            vec![
                "composition_contract",
                "unknown_acceptance_refusal_kind_wire_code",
                "wire_code=254",
            ],
        ),
    ];
    let replayed = WalletError::from_replayed_failure(build_replayed_wallet_failure_error_params(
        ReplayedWalletFailureErrorParamsOverrides::default(),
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
    let contract_rendered: Vec<(String, String, Vec<&'static str>)> = contract_cases
        .into_iter()
        .map(|(violation, expected_tokens)| {
            let err = WalletError::from_live_refusal(build_live_wallet_refusal_error_params(
                LiveWalletRefusalErrorParamsOverrides {
                    detail: Some(LiveWalletRefusalDetail::CompositionContract { violation }),
                    unconsumed_presence_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(sentinel_form),
                            material: Some(SingleUseMaterial::Public(sentinel.as_bytes().to_vec())),
                        },
                    ))),
                    ..LiveWalletRefusalErrorParamsOverrides::default()
                },
            ));
            (err.to_string(), format!("{err:?}"), expected_tokens)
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
    for (display_out, debug_out, expected_tokens) in contract_rendered {
        assert!(!display_out.contains(sentinel));
        assert!(!debug_out.contains(sentinel));
        assert!(display_out.contains("value_refusal"));
        assert!(display_out.contains("wallet_receipt_and_isolation_gate"));
        assert!(display_out.contains("eip1193"));
        assert!(display_out.contains("correct_request_or_access_scope"));
        assert!(display_out.contains("presence_confirmation_nonce"));
        for token in expected_tokens {
            assert!(
                display_out.contains(token),
                "missing token {token:?} in {display_out:?}"
            );
        }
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

/// Covers: IW-07@v2, XA-04@v2, BRANCH-STD-ERROR-SOURCE-CHAIN
/// Contract: std::error::Error::source returns Some on MemberSource, DeclarationValidation, and WalletErrorInvariantError, and None on all pure data WalletRefusalDetail variants and all WalletErrorValidationReason variants.
/// Arrange: MemberSource WalletError, DeclarationValidation WalletError, all other 13 live refusal variants, ReplayedFailure, all 4 WalletErrorValidationReason variants, and WalletErrorInvariantError.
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
    let chain_id = build_caip2_chain_id(Default::default());
    let account = build_caip10_account_id(Default::default());
    let all_live_details = vec![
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
            expected_chain_id: Box::new(chain_id.clone()),
            actual_chain_id: Box::new(chain_id.clone()),
            expected_account: Box::new(account.clone()),
            actual_account: Box::new(account.clone()),
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::TargetContract {
                target_contract: Box::new(build_principal_id(Default::default())),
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
            target_chain_id: Box::new(chain_id),
            signer_account: Box::new(account),
            intent_nonce: Some(build_intent_nonce(Default::default())),
        },
        LiveWalletRefusalDetail::EmittedSignedIntentForm {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: Some(SignedIntentFormDescriptor::EvmEip712),
        },
        LiveWalletRefusalDetail::CompositionContract {
            violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
        },
    ];
    let replayed = WalletError::from_replayed_failure(build_replayed_wallet_failure_error_params(
        ReplayedWalletFailureErrorParamsOverrides::default(),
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
