//! Unit tests for `WalletCompositionRefusal` secret-free `std::fmt::Display` and `std::error::Error::source` across all 28 variants.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalViewOverrides, build_principal_id,
    build_protocol_bytes64_principal_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountIdConstructorParamsOverrides, WalletCallBoundsConstructorParamsOverrides,
    WalletCrossSlotRelation, WalletIdentifier, WalletOperationKind, WalletOutputSlotInheritance,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor, build_caip10_account_id,
    build_wallet_call_bounds,
};

use super::interface::{WalletAcceptanceRefusalKind, WalletCompositionRefusal};

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-REFUSAL-DISPLAY-AND-ERROR-SOURCE
/// Contract: WalletCompositionRefusal::fmt writes non-empty secret-free canonical Display text carrying refusal_kind().name() and canonical snake-case tokens (with zero Rust Debug variant names), and std::error::Error::source returns None across all 28 variants (including both Some and None presence-ticket Display arms).
/// Arrange: table of all 28 WalletCompositionRefusal variants (plus PresenceTicketPolicyUnsatisfied with Some) built directly from builders and forbidden Rust Debug variant-name markers.
/// Act: format each variant via Display and query std::error::Error::source().
/// Assert: every Display string contains refusal_kind().name() and its expected canonical token, omits every forbidden Debug marker, and Error::source() is None.
#[test]
fn refusal_display_is_canonical_secret_free_and_error_source_is_none() {
    // Arrange
    let base_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides::default());
    let base_account =
        build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides::default());
    let pq_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x5A; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let plan_bounds = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(45_000),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let member_bounds =
        build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides::default());
    let cases = [
        (
            WalletCompositionRefusal::UnknownRefusalKindName {
                unrecognized_name: "bogus_kind".to_owned(),
            },
            WalletAcceptanceRefusalKind::UnknownIdentifier,
            "bogus_kind",
        ),
        (
            WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code: 0_u8 },
            WalletAcceptanceRefusalKind::UnknownIdentifier,
            "0",
        ),
        (
            WalletCompositionRefusal::ExecutionScopeUnsupported {
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
            WalletAcceptanceRefusalKind::ExecutionScope,
            "saga_finalizer",
        ),
        (
            WalletCompositionRefusal::NamespaceUnsupportedByMember {
                member_id: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
            },
            WalletAcceptanceRefusalKind::MemberNamespace,
            "chainpq",
        ),
        (
            WalletCompositionRefusal::PlanSessionFormMemberMismatch {
                declared_member: WalletIdentifier::Eip1193,
                plan_session_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            },
            WalletAcceptanceRefusalKind::MemberNamespace,
            "wallet_session_walletconnect_base_eip712",
        ),
        (
            WalletCompositionRefusal::OperationNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                operation: WalletOperationKind::SignExplicitNonceIntent,
            },
            WalletAcceptanceRefusalKind::Operation,
            "sign_explicit_nonce_intent",
        ),
        (
            WalletCompositionRefusal::InputOperationMismatch {
                expected_operation: WalletOperationKind::InspectActiveSession,
                actual_operation: WalletOperationKind::SignExplicitNonceIntent,
            },
            WalletAcceptanceRefusalKind::Operation,
            "inspect_active_session",
        ),
        (
            WalletCompositionRefusal::ChainOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                chain_id: Box::new(base_chain),
            },
            WalletAcceptanceRefusalKind::AccessScope,
            "eip155:8453",
        ),
        (
            WalletCompositionRefusal::AccountOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                account: Box::new(base_account),
            },
            WalletAcceptanceRefusalKind::AccessScope,
            "eip155:8453:0x",
        ),
        (
            WalletCompositionRefusal::TargetContractOutsideMemberScope {
                member_id: WalletIdentifier::WalletConnect,
                contract: Box::new(pq_contract),
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            WalletAcceptanceRefusalKind::AccessScope,
            "protocol_bytes64",
        ),
        (
            WalletCompositionRefusal::ActionOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                action_kind: IntentActionKind::Deliver,
            },
            WalletAcceptanceRefusalKind::AccessScope,
            "deliver",
        ),
        (
            WalletCompositionRefusal::PlanCallBoundsExceedMemberCeiling {
                plan_bounds: Box::new(plan_bounds),
                member_bounds: Box::new(member_bounds),
            },
            WalletAcceptanceRefusalKind::CallBounds,
            "45000",
        ),
        (
            WalletCompositionRefusal::SessionSlotFormMismatch {
                expected_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
                actual_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            },
            WalletAcceptanceRefusalKind::SessionSlot,
            "wallet_session_eip1193_base_eip712",
        ),
        (
            WalletCompositionRefusal::UnexpectedSigningRequestSlot {
                actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            "wallet_signing_request_base_eip712",
        ),
        (
            WalletCompositionRefusal::MissingSigningRequestSlot {
                expected_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            "wallet_signing_request_chainpq_ct_sign_intent",
        ),
        (
            WalletCompositionRefusal::SigningRequestSlotFormMismatch {
                expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
                actual_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            "wallet_signing_request_chainpq_ct_sign_intent",
        ),
        (
            WalletCompositionRefusal::UnsupportedSigningScheme {
                member_id: WalletIdentifier::Eip1193,
                scheme_id: SignatureSchemeId::MlDsa87,
            },
            WalletAcceptanceRefusalKind::SigningScheme,
            "ml_dsa_87",
        ),
        (
            WalletCompositionRefusal::SignerCommitmentFormNotAccepted {
                member_id: WalletIdentifier::Eip1193,
                actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            WalletAcceptanceRefusalKind::SignerCommitmentSlot,
            "handshake_key_commitment_pq_or_hybrid",
        ),
        (
            WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes {
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            WalletAcceptanceRefusalKind::SignerCommitmentSlot,
            "handshake_key_commitment_launch_stage",
        ),
        (
            WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
                required_policy: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
                actual_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            },
            WalletAcceptanceRefusalKind::PqAnchorSlot,
            "rotation_guarded_ml_dsa_87",
        ),
        (
            WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            WalletAcceptanceRefusalKind::PqAnchorSlot,
            "pq_key_commitment_initial_ml_dsa_87",
        ),
        (
            WalletCompositionRefusal::SecretSingleUseTicketForbidden {
                actual_form: SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 32,
                    },
                },
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            "holder_seed:custody_protected:32B",
        ),
        (
            WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
                required_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                actual_form: None,
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            "mandatory_presence_confirmation unsatisfied by absent presence_ticket slot",
        ),
        (
            WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
                required_policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
                actual_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::SignedIntent,
                    declared_byte_length: 64,
                }),
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            "optional_public_presence_nonce unsatisfied by form ",
        ),
        (
            WalletCompositionRefusal::PresenceTicketPayloadNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                payload_kind: SingleUsePayloadKind::Public,
                scope: SingleUseScope::Unscoped,
                public_material_kind: Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce),
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            "presence_confirmation_nonce",
        ),
        (
            WalletCompositionRefusal::ForbiddenSecretMaterialInWalletSlot {
                custody_class: SecretCustodyClass::CustodyProtected,
                material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                actual_form: SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: 32,
                },
            },
            WalletAcceptanceRefusalKind::SecretIsolation,
            "recipient_envelope_secret",
        ),
        (
            WalletCompositionRefusal::SessionAuthSecretDisallowedByPolicy {
                member_policy: WalletSessionAuthPolicy::NoTransportAuthSecret,
                plan_policy: WalletSessionAuthPolicy::MemoryOnlyVerificationToken,
                actual_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 32,
                },
            },
            WalletAcceptanceRefusalKind::SecretIsolation,
            "no_transport_auth_secret",
        ),
        (
            WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_relation:
                    WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority,
            },
            WalletAcceptanceRefusalKind::DeclarationContract,
            "chainpq_and_rotation_enforce_ml_dsa_87_authority",
        ),
        (
            WalletCompositionRefusal::MissingOutputInheritanceRule {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_rule: WalletOutputSlotInheritance::canonical().signed_intent_emitted_form,
            },
            WalletAcceptanceRefusalKind::DeclarationContract,
            "emitted_signed_intent_form",
        ),
    ];
    let forbidden_debug_markers = [
        "Eip1193",
        "WalletConnect",
        "SagaFinalizer",
        "SignExplicitNonceIntent",
        "InspectActiveSession",
        "SignedIntent",
        "PostQuantumOrHybridHandshake",
        "RotationGuardedMlDsa87",
        "RecipientEnvelopeSecret",
        "NoTransportAuthSecret",
    ];

    // Act
    let outputs: Vec<_> = cases
        .into_iter()
        .map(|(refusal, expected_kind, expected_fragment)| {
            let rendered = refusal.to_string();
            let has_source = refusal.source().is_some();
            (rendered, expected_kind, expected_fragment, has_source)
        })
        .collect();

    // Assert
    for (rendered, expected_kind, expected_fragment, has_source) in outputs {
        assert!(!rendered.is_empty());
        assert!(
            rendered.contains(expected_kind.name()),
            "Display '{rendered}' must contain refusal kind '{}'",
            expected_kind.name()
        );
        assert!(
            rendered.contains(expected_fragment),
            "Display '{rendered}' must contain canonical fragment '{expected_fragment}'"
        );
        for marker in forbidden_debug_markers {
            assert!(
                !rendered.contains(marker),
                "Display '{rendered}' must not contain Rust Debug token '{marker}'"
            );
        }
        assert!(!has_source);
    }
} // refusal_display_is_canonical_secret_free_and_error_source_is_none
