//! Total spellings, nonzero `u8` wire codes, refusal-kind/slot projections, secret-free `Display`, and `Error` implementations for [`WalletAcceptanceRefusalKind`] and [`WalletCompositionRefusal`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;

use crate::declaration::WalletInputSlot;

use super::interface::{
    WalletAcceptanceRefusalKind, WalletAcceptanceRefusalKindAdmissionReturn,
    WalletCompositionRefusal,
};

impl WalletAcceptanceRefusalKind {
    /// All closed refusal-classification variants in strictly ascending `Ord` and nonzero `wire_code` order (`1_u8..=14_u8`).
    pub const ALL: [Self; 14] = [
        Self::UnknownIdentifier,
        Self::ExecutionScope,
        Self::MemberNamespace,
        Self::Operation,
        Self::AccessScope,
        Self::CallBounds,
        Self::SessionSlot,
        Self::SigningRequestSlot,
        Self::SigningScheme,
        Self::SignerCommitmentSlot,
        Self::PqAnchorSlot,
        Self::PresenceTicketSlot,
        Self::SecretIsolation,
        Self::DeclarationContract,
    ];

    /// Returns the distinct canonical lowercase snake-case boundary spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnknownIdentifier => "unknown_identifier",
            Self::ExecutionScope => "execution_scope",
            Self::MemberNamespace => "member_namespace",
            Self::Operation => "operation",
            Self::AccessScope => "access_scope",
            Self::CallBounds => "call_bounds",
            Self::SessionSlot => "session_slot",
            Self::SigningRequestSlot => "signing_request_slot",
            Self::SigningScheme => "signing_scheme",
            Self::SignerCommitmentSlot => "signer_commitment_slot",
            Self::PqAnchorSlot => "pq_anchor_slot",
            Self::PresenceTicketSlot => "presence_ticket_slot",
            Self::SecretIsolation => "secret_isolation",
            Self::DeclarationContract => "declaration_contract",
        }
    }

    /// Admits a boundary spelling into [`WalletAcceptanceRefusalKind`], refusing unrecognized text fail-closed.
    pub fn try_from_name(name: &str) -> WalletAcceptanceRefusalKindAdmissionReturn {
        for variant in Self::ALL {
            if variant.name() == name {
                return Ok(variant);
            }
        }
        Err(WalletCompositionRefusal::UnknownRefusalKindName {
            unrecognized_name: name.to_owned(),
        })
    }

    /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved and refused).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnknownIdentifier => 1_u8,
            Self::ExecutionScope => 2_u8,
            Self::MemberNamespace => 3_u8,
            Self::Operation => 4_u8,
            Self::AccessScope => 5_u8,
            Self::CallBounds => 6_u8,
            Self::SessionSlot => 7_u8,
            Self::SigningRequestSlot => 8_u8,
            Self::SigningScheme => 9_u8,
            Self::SignerCommitmentSlot => 10_u8,
            Self::PqAnchorSlot => 11_u8,
            Self::PresenceTicketSlot => 12_u8,
            Self::SecretIsolation => 13_u8,
            Self::DeclarationContract => 14_u8,
        }
    }

    /// Admits a nonzero `u8` wire code in `1_u8..=14_u8`, refusing `0_u8` and out-of-range codes fail-closed.
    pub const fn try_from_wire_code(wire_code: u8) -> WalletAcceptanceRefusalKindAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::UnknownIdentifier),
            2_u8 => Ok(Self::ExecutionScope),
            3_u8 => Ok(Self::MemberNamespace),
            4_u8 => Ok(Self::Operation),
            5_u8 => Ok(Self::AccessScope),
            6_u8 => Ok(Self::CallBounds),
            7_u8 => Ok(Self::SessionSlot),
            8_u8 => Ok(Self::SigningRequestSlot),
            9_u8 => Ok(Self::SigningScheme),
            10_u8 => Ok(Self::SignerCommitmentSlot),
            11_u8 => Ok(Self::PqAnchorSlot),
            12_u8 => Ok(Self::PresenceTicketSlot),
            13_u8 => Ok(Self::SecretIsolation),
            14_u8 => Ok(Self::DeclarationContract),
            _ => Err(WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code }),
        }
    }
}

impl TryFrom<&str> for WalletAcceptanceRefusalKind {
    type Error = WalletCompositionRefusal;

    fn try_from(value: &str) -> WalletAcceptanceRefusalKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for WalletAcceptanceRefusalKind {
    type Error = WalletCompositionRefusal;

    fn try_from(value: u8) -> WalletAcceptanceRefusalKindAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}

impl WalletCompositionRefusal {
    /// Classifies `self` into its closed [`WalletAcceptanceRefusalKind`].
    #[must_use]
    pub const fn refusal_kind(&self) -> WalletAcceptanceRefusalKind {
        match self {
            Self::UnknownRefusalKindName { .. } | Self::UnknownRefusalKindWireCode { .. } => {
                WalletAcceptanceRefusalKind::UnknownIdentifier
            }
            Self::ExecutionScopeUnsupported { .. } => WalletAcceptanceRefusalKind::ExecutionScope,
            Self::NamespaceUnsupportedByMember { .. }
            | Self::PlanSessionFormMemberMismatch { .. } => {
                WalletAcceptanceRefusalKind::MemberNamespace
            }
            Self::OperationNotAcceptedByMember { .. } | Self::InputOperationMismatch { .. } => {
                WalletAcceptanceRefusalKind::Operation
            }
            Self::ChainOutsideMemberScope { .. }
            | Self::AccountOutsideMemberScope { .. }
            | Self::TargetContractOutsideMemberScope { .. }
            | Self::ActionOutsideMemberScope { .. } => WalletAcceptanceRefusalKind::AccessScope,
            Self::PlanCallBoundsExceedMemberCeiling { .. } => {
                WalletAcceptanceRefusalKind::CallBounds
            }
            Self::SessionSlotFormMismatch { .. } => WalletAcceptanceRefusalKind::SessionSlot,
            Self::UnexpectedSigningRequestSlot { .. }
            | Self::MissingSigningRequestSlot { .. }
            | Self::SigningRequestSlotFormMismatch { .. } => {
                WalletAcceptanceRefusalKind::SigningRequestSlot
            }
            Self::UnsupportedSigningScheme { .. } => WalletAcceptanceRefusalKind::SigningScheme,
            Self::SignerCommitmentFormNotAccepted { .. }
            | Self::SignerCommitmentDisjointFromPlanSchemes { .. } => {
                WalletAcceptanceRefusalKind::SignerCommitmentSlot
            }
            Self::PqAnchorPolicyUnsatisfied { .. }
            | Self::PqAnchorFormNotAcceptedByMember { .. } => {
                WalletAcceptanceRefusalKind::PqAnchorSlot
            }
            Self::SecretSingleUseTicketForbidden { .. }
            | Self::PresenceTicketPolicyUnsatisfied { .. }
            | Self::PresenceTicketPayloadNotAcceptedByMember { .. } => {
                WalletAcceptanceRefusalKind::PresenceTicketSlot
            }
            Self::ForbiddenSecretMaterialInWalletSlot { .. }
            | Self::SessionAuthSecretDisallowedByPolicy { .. } => {
                WalletAcceptanceRefusalKind::SecretIsolation
            }
            Self::MissingRequiredCrossSlotRelation { .. }
            | Self::MissingOutputInheritanceRule { .. } => {
                WalletAcceptanceRefusalKind::DeclarationContract
            }
        }
    }

    /// Projects input-slot form violations onto `Some(WalletInputSlot)` for pre-decode receipt-form refusal mapping and non-slot refusals onto `None`.
    #[must_use]
    pub const fn refused_input_slot(&self) -> Option<WalletInputSlot> {
        match self {
            Self::SessionSlotFormMismatch { .. } => Some(WalletInputSlot::SessionBinding),
            Self::UnexpectedSigningRequestSlot { .. }
            | Self::MissingSigningRequestSlot { .. }
            | Self::SigningRequestSlotFormMismatch { .. } => Some(WalletInputSlot::SigningRequest),
            Self::SignerCommitmentFormNotAccepted { .. }
            | Self::SignerCommitmentDisjointFromPlanSchemes { .. } => {
                Some(WalletInputSlot::SignerKeyCommitment)
            }
            Self::PqAnchorPolicyUnsatisfied { .. }
            | Self::PqAnchorFormNotAcceptedByMember { .. } => {
                Some(WalletInputSlot::PqRotationAnchor)
            }
            Self::SecretSingleUseTicketForbidden { .. }
            | Self::PresenceTicketPolicyUnsatisfied { .. }
            | Self::PresenceTicketPayloadNotAcceptedByMember { .. } => {
                Some(WalletInputSlot::PresenceTicket)
            }
            Self::ForbiddenSecretMaterialInWalletSlot { .. }
            | Self::SessionAuthSecretDisallowedByPolicy { .. } => {
                Some(WalletInputSlot::SessionAuthToken)
            }
            Self::UnknownRefusalKindName { .. }
            | Self::UnknownRefusalKindWireCode { .. }
            | Self::ExecutionScopeUnsupported { .. }
            | Self::NamespaceUnsupportedByMember { .. }
            | Self::PlanSessionFormMemberMismatch { .. }
            | Self::OperationNotAcceptedByMember { .. }
            | Self::InputOperationMismatch { .. }
            | Self::ChainOutsideMemberScope { .. }
            | Self::AccountOutsideMemberScope { .. }
            | Self::TargetContractOutsideMemberScope { .. }
            | Self::ActionOutsideMemberScope { .. }
            | Self::PlanCallBoundsExceedMemberCeiling { .. }
            | Self::UnsupportedSigningScheme { .. }
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::MissingOutputInheritanceRule { .. } => None,
        }
    }
}

impl Display for WalletCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let kind_name = self.refusal_kind().name();
        match self {
            Self::UnknownRefusalKindName { unrecognized_name } => write!(
                f,
                "{kind_name}: unrecognized wallet acceptance refusal kind name '{unrecognized_name}'"
            ),
            Self::UnknownRefusalKindWireCode { wire_code } => write!(
                f,
                "{kind_name}: unrecognized wallet acceptance refusal kind wire code {wire_code}"
            ),
            Self::ExecutionScopeUnsupported { actual_scope } => write!(
                f,
                "{kind_name}: signing-only wallet-port refuses execution scope {}",
                actual_scope.name()
            ),
            Self::NamespaceUnsupportedByMember {
                member_id,
                namespace,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not support CAIP-2 namespace {}",
                member_id.name(),
                namespace.name()
            ),
            Self::PlanSessionFormMemberMismatch {
                declared_member,
                plan_session_form,
            } => write!(
                f,
                "{kind_name}: declared wallet member {} disagrees with planned session form {}",
                declared_member.name(),
                plan_session_form.name()
            ),
            Self::OperationNotAcceptedByMember {
                member_id,
                operation,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not accept operation {}",
                member_id.name(),
                operation.name()
            ),
            Self::InputOperationMismatch {
                expected_operation,
                actual_operation,
            } => write!(
                f,
                "{kind_name}: input operation {} disagrees with planned operation {}",
                actual_operation.name(),
                expected_operation.name()
            ),
            Self::ChainOutsideMemberScope {
                member_id,
                chain_id,
            } => write!(
                f,
                "{kind_name}: chain {chain_id} lies outside wallet member {} access scope",
                member_id.name()
            ),
            Self::AccountOutsideMemberScope { member_id, account } => write!(
                f,
                "{kind_name}: account {account} lies outside wallet member {} access scope",
                member_id.name()
            ),
            Self::TargetContractOutsideMemberScope {
                member_id,
                contract,
                expected_principal_form,
            } => write!(
                f,
                "{kind_name}: target contract principal form {} (expected {}) lies outside wallet member {} access scope",
                contract.form_descriptor().name(),
                expected_principal_form.name(),
                member_id.name()
            ),
            Self::ActionOutsideMemberScope {
                member_id,
                action_kind,
            } => write!(
                f,
                "{kind_name}: intent action {} lies outside wallet member {} access scope",
                action_kind.name(),
                member_id.name()
            ),
            Self::PlanCallBoundsExceedMemberCeiling {
                plan_bounds,
                member_bounds,
            } => write!(
                f,
                "{kind_name}: plan call bounds (deadline={}ms, max_rpc_bytes={}, max_retries={}) exceed member ceiling (deadline={}ms, max_rpc_bytes={}, max_retries={})",
                plan_bounds.signing_deadline_millis(),
                plan_bounds.max_rpc_response_bytes(),
                plan_bounds.max_transient_retries(),
                member_bounds.signing_deadline_millis(),
                member_bounds.max_rpc_response_bytes(),
                member_bounds.max_transient_retries()
            ),
            Self::SessionSlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "{kind_name}: session slot form {} disagrees with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::UnexpectedSigningRequestSlot { actual_form } => write!(
                f,
                "{kind_name}: inspect_active_session received unexpected signing request form {}",
                actual_form.name()
            ),
            Self::MissingSigningRequestSlot { expected_form } => write!(
                f,
                "{kind_name}: sign_explicit_nonce_intent omitted required signing request form {}",
                expected_form.name()
            ),
            Self::SigningRequestSlotFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "{kind_name}: signing request slot form {} disagrees with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::UnsupportedSigningScheme {
                member_id,
                scheme_id,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not support signature scheme {}",
                member_id.name(),
                scheme_id.name()
            ),
            Self::SignerCommitmentFormNotAccepted {
                member_id,
                actual_form,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not accept signer commitment form {}",
                member_id.name(),
                actual_form.name()
            ),
            Self::SignerCommitmentDisjointFromPlanSchemes { actual_form } => write!(
                f,
                "{kind_name}: signer commitment form {} admits no planned signature scheme",
                actual_form.name()
            ),
            Self::PqAnchorPolicyUnsatisfied {
                required_policy,
                actual_form,
            } => write!(
                f,
                "{kind_name}: PQ anchor policy {} unsatisfied by form {}",
                required_policy.name(),
                actual_form.map_or("none", PqKeyCommitmentFormDescriptor::name)
            ),
            Self::PqAnchorFormNotAcceptedByMember {
                member_id,
                actual_form,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not accept PQ anchor form {}",
                member_id.name(),
                actual_form.name()
            ),
            Self::SecretSingleUseTicketForbidden { actual_form } => write!(
                f,
                "{kind_name}: secret-backed single-use presence ticket form {actual_form} is forbidden in external wallet slots"
            ),
            Self::PresenceTicketPolicyUnsatisfied {
                required_policy,
                actual_form,
            } => match actual_form {
                Some(form) => write!(
                    f,
                    "{kind_name}: presence ticket policy {} unsatisfied by form {form}",
                    required_policy.name()
                ),
                None => write!(
                    f,
                    "{kind_name}: presence ticket policy {} unsatisfied by absent presence_ticket slot",
                    required_policy.name()
                ),
            },
            Self::PresenceTicketPayloadNotAcceptedByMember {
                member_id,
                payload_kind,
                scope,
                public_material_kind,
            } => write!(
                f,
                "{kind_name}: wallet member {} does not accept presence ticket payload {} (scope={}, material={})",
                member_id.name(),
                payload_kind.name(),
                scope.name(),
                public_material_kind.map_or("none", PublicSingleUseMaterialKind::name)
            ),
            Self::ForbiddenSecretMaterialInWalletSlot {
                custody_class,
                material_kind,
                actual_form,
            } => write!(
                f,
                "{kind_name}: secret material {} (custody={}, form={actual_form}) is forbidden in external wallet slots",
                material_kind.name(),
                custody_class.name()
            ),
            Self::SessionAuthSecretDisallowedByPolicy {
                member_policy,
                plan_policy,
                actual_form,
            } => write!(
                f,
                "{kind_name}: session auth secret {actual_form} disallowed by member policy {} / plan policy {}",
                member_policy.name(),
                plan_policy.name()
            ),
            Self::MissingRequiredCrossSlotRelation {
                operation,
                missing_relation,
            } => write!(
                f,
                "{kind_name}: declaration omits required cross-slot relation {} for operation {}",
                missing_relation.name(),
                operation.name()
            ),
            Self::MissingOutputInheritanceRule {
                operation,
                missing_rule,
            } => write!(
                f,
                "{kind_name}: declaration omits output inheritance rule {}.{}<-{} for operation {}",
                missing_rule.output_slot.name(),
                missing_rule.inherited_property.name(),
                missing_rule.source_input_slot.name(),
                operation.name()
            ),
        }
    }
}

impl Error for WalletCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnknownRefusalKindName { .. }
            | Self::UnknownRefusalKindWireCode { .. }
            | Self::ExecutionScopeUnsupported { .. }
            | Self::NamespaceUnsupportedByMember { .. }
            | Self::PlanSessionFormMemberMismatch { .. }
            | Self::OperationNotAcceptedByMember { .. }
            | Self::InputOperationMismatch { .. }
            | Self::ChainOutsideMemberScope { .. }
            | Self::AccountOutsideMemberScope { .. }
            | Self::TargetContractOutsideMemberScope { .. }
            | Self::ActionOutsideMemberScope { .. }
            | Self::PlanCallBoundsExceedMemberCeiling { .. }
            | Self::SessionSlotFormMismatch { .. }
            | Self::UnexpectedSigningRequestSlot { .. }
            | Self::MissingSigningRequestSlot { .. }
            | Self::SigningRequestSlotFormMismatch { .. }
            | Self::UnsupportedSigningScheme { .. }
            | Self::SignerCommitmentFormNotAccepted { .. }
            | Self::SignerCommitmentDisjointFromPlanSchemes { .. }
            | Self::PqAnchorPolicyUnsatisfied { .. }
            | Self::PqAnchorFormNotAcceptedByMember { .. }
            | Self::SecretSingleUseTicketForbidden { .. }
            | Self::PresenceTicketPolicyUnsatisfied { .. }
            | Self::PresenceTicketPayloadNotAcceptedByMember { .. }
            | Self::ForbiddenSecretMaterialInWalletSlot { .. }
            | Self::SessionAuthSecretDisallowedByPolicy { .. }
            | Self::MissingRequiredCrossSlotRelation { .. }
            | Self::MissingOutputInheritanceRule { .. } => None,
        }
    }
}
