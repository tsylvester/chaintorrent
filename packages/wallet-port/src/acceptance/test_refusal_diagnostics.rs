//! Unit tests for `WalletCompositionRefusal::refusal_kind` and `refused_input_slot` across all 28 variants.

use std::collections::BTreeSet;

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
    WalletCrossSlotRelation, WalletIdentifier, WalletInputSlot, WalletOperationKind,
    WalletOutputSlotInheritance, WalletPqAnchorRequirement, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    build_caip10_account_id, build_wallet_call_bounds,
};

use super::interface::{WalletAcceptanceRefusalKind, WalletCompositionRefusal};

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-REFUSAL-CLASSIFICATION-AND-SLOT-PROJECTION
/// Contract: WalletCompositionRefusal::refusal_kind and refused_input_slot map every one of the 28 variants onto its exact WalletAcceptanceRefusalKind (covering all 14 kinds) and exact Option<WalletInputSlot> (covering all 6 input slots).
/// Arrange: table of all 28 WalletCompositionRefusal variants constructed directly from builders paired with their expected WalletAcceptanceRefusalKind and Option<WalletInputSlot>.
/// Act: evaluate refusal_kind() and refused_input_slot() across all 28 entries.
/// Assert: every projection matches its expected kind and slot, all 14 WalletAcceptanceRefusalKind variants are covered, and all 6 WalletInputSlot variants are covered.
#[test]
fn refusal_classification_and_input_slot_projections_cover_all_28_variants() {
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
            None,
        ),
        (
            WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code: 0_u8 },
            WalletAcceptanceRefusalKind::UnknownIdentifier,
            None,
        ),
        (
            WalletCompositionRefusal::ExecutionScopeUnsupported {
                actual_scope: IdempotencyScopeKind::SagaFinalizer,
            },
            WalletAcceptanceRefusalKind::ExecutionScope,
            None,
        ),
        (
            WalletCompositionRefusal::NamespaceUnsupportedByMember {
                member_id: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
            },
            WalletAcceptanceRefusalKind::MemberNamespace,
            None,
        ),
        (
            WalletCompositionRefusal::PlanSessionFormMemberMismatch {
                declared_member: WalletIdentifier::Eip1193,
                plan_session_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            },
            WalletAcceptanceRefusalKind::MemberNamespace,
            None,
        ),
        (
            WalletCompositionRefusal::OperationNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                operation: WalletOperationKind::SignExplicitNonceIntent,
            },
            WalletAcceptanceRefusalKind::Operation,
            None,
        ),
        (
            WalletCompositionRefusal::InputOperationMismatch {
                expected_operation: WalletOperationKind::InspectActiveSession,
                actual_operation: WalletOperationKind::SignExplicitNonceIntent,
            },
            WalletAcceptanceRefusalKind::Operation,
            None,
        ),
        (
            WalletCompositionRefusal::ChainOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                chain_id: Box::new(base_chain),
            },
            WalletAcceptanceRefusalKind::AccessScope,
            None,
        ),
        (
            WalletCompositionRefusal::AccountOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                account: Box::new(base_account),
            },
            WalletAcceptanceRefusalKind::AccessScope,
            None,
        ),
        (
            WalletCompositionRefusal::TargetContractOutsideMemberScope {
                member_id: WalletIdentifier::WalletConnect,
                contract: Box::new(pq_contract),
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
            WalletAcceptanceRefusalKind::AccessScope,
            None,
        ),
        (
            WalletCompositionRefusal::ActionOutsideMemberScope {
                member_id: WalletIdentifier::Eip1193,
                action_kind: IntentActionKind::Deliver,
            },
            WalletAcceptanceRefusalKind::AccessScope,
            None,
        ),
        (
            WalletCompositionRefusal::PlanCallBoundsExceedMemberCeiling {
                plan_bounds: Box::new(plan_bounds),
                member_bounds: Box::new(member_bounds),
            },
            WalletAcceptanceRefusalKind::CallBounds,
            None,
        ),
        (
            WalletCompositionRefusal::SessionSlotFormMismatch {
                expected_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
                actual_form: WalletSessionFormDescriptor::WalletConnectBaseEip712,
            },
            WalletAcceptanceRefusalKind::SessionSlot,
            Some(WalletInputSlot::SessionBinding),
        ),
        (
            WalletCompositionRefusal::UnexpectedSigningRequestSlot {
                actual_form: WalletSigningRequestFormDescriptor::BaseEip712,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            Some(WalletInputSlot::SigningRequest),
        ),
        (
            WalletCompositionRefusal::MissingSigningRequestSlot {
                expected_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            Some(WalletInputSlot::SigningRequest),
        ),
        (
            WalletCompositionRefusal::SigningRequestSlotFormMismatch {
                expected_form: WalletSigningRequestFormDescriptor::BaseEip712,
                actual_form: WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            },
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            Some(WalletInputSlot::SigningRequest),
        ),
        (
            WalletCompositionRefusal::UnsupportedSigningScheme {
                member_id: WalletIdentifier::Eip1193,
                scheme_id: SignatureSchemeId::MlDsa87,
            },
            WalletAcceptanceRefusalKind::SigningScheme,
            None,
        ),
        (
            WalletCompositionRefusal::SignerCommitmentFormNotAccepted {
                member_id: WalletIdentifier::Eip1193,
                actual_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            },
            WalletAcceptanceRefusalKind::SignerCommitmentSlot,
            Some(WalletInputSlot::SignerKeyCommitment),
        ),
        (
            WalletCompositionRefusal::SignerCommitmentDisjointFromPlanSchemes {
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
            WalletAcceptanceRefusalKind::SignerCommitmentSlot,
            Some(WalletInputSlot::SignerKeyCommitment),
        ),
        (
            WalletCompositionRefusal::PqAnchorPolicyUnsatisfied {
                required_policy: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
                actual_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            },
            WalletAcceptanceRefusalKind::PqAnchorSlot,
            Some(WalletInputSlot::PqRotationAnchor),
        ),
        (
            WalletCompositionRefusal::PqAnchorFormNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                actual_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
            WalletAcceptanceRefusalKind::PqAnchorSlot,
            Some(WalletInputSlot::PqRotationAnchor),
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
            Some(WalletInputSlot::PresenceTicket),
        ),
        (
            WalletCompositionRefusal::PresenceTicketPolicyUnsatisfied {
                required_policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                actual_form: None,
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            Some(WalletInputSlot::PresenceTicket),
        ),
        (
            WalletCompositionRefusal::PresenceTicketPayloadNotAcceptedByMember {
                member_id: WalletIdentifier::Eip1193,
                payload_kind: SingleUsePayloadKind::Public,
                scope: SingleUseScope::Unscoped,
                public_material_kind: Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce),
            },
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            Some(WalletInputSlot::PresenceTicket),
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
            Some(WalletInputSlot::SessionAuthToken),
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
            Some(WalletInputSlot::SessionAuthToken),
        ),
        (
            WalletCompositionRefusal::MissingRequiredCrossSlotRelation {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_relation:
                    WalletCrossSlotRelation::ChainPqAndRotationEnforceMlDsa87Authority,
            },
            WalletAcceptanceRefusalKind::DeclarationContract,
            None,
        ),
        (
            WalletCompositionRefusal::MissingOutputInheritanceRule {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                missing_rule: WalletOutputSlotInheritance::canonical().signed_intent_emitted_form,
            },
            WalletAcceptanceRefusalKind::DeclarationContract,
            None,
        ),
    ];
    let mut seen_kinds = BTreeSet::new();
    let mut seen_slots = BTreeSet::new();

    // Act
    let projections: Vec<_> = cases
        .into_iter()
        .map(|(refusal, expected_kind, expected_slot)| {
            (
                refusal.refusal_kind(),
                expected_kind,
                refusal.refused_input_slot(),
                expected_slot,
            )
        })
        .collect();

    // Assert
    assert_eq!(projections.len(), 28);
    for (actual_kind, expected_kind, actual_slot, expected_slot) in projections {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(actual_slot, expected_slot);
        seen_kinds.insert(actual_kind);
        if let Some(slot) = actual_slot {
            seen_slots.insert(slot);
        }
    }
    assert_eq!(
        seen_kinds,
        WalletAcceptanceRefusalKind::ALL.into_iter().collect()
    );
    assert_eq!(seen_slots, WalletInputSlot::ALL.into_iter().collect());
} // refusal_classification_and_input_slot_projections_cover_all_28_variants
