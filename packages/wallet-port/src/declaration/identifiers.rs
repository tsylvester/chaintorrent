//! Total spellings, nonzero `u8` wire codes, and boundary admissions for all closed-set types in [`super`].

use super::interface::{
    WalletCrashRepetition, WalletCrashRepetitionAdmissionReturn, WalletCrossSlotRelation,
    WalletCrossSlotRelationAdmissionReturn, WalletCustodyIsolationPosture,
    WalletCustodyIsolationPostureAdmissionReturn, WalletDeclarationDomain,
    WalletDeclarationDomainAdmissionReturn, WalletEffectPosture,
    WalletEffectPostureAdmissionReturn, WalletEncodingVersion,
    WalletEncodingVersionAdmissionReturn, WalletIdentifier, WalletIdentifierAdmissionReturn,
    WalletInheritedProperty, WalletInheritedPropertyAdmissionReturn, WalletInnerFamilyKind,
    WalletInnerFamilyKindAdmissionReturn, WalletInputSlot, WalletInputSlotAdmissionReturn,
    WalletOperationKind, WalletOperationKindAdmissionReturn, WalletOutputSlot,
    WalletOutputSlotAdmissionReturn, WalletPqAnchorRequirement,
    WalletPqAnchorRequirementAdmissionReturn, WalletPresenceTicketPolicy,
    WalletPresenceTicketPolicyAdmissionReturn, WalletRequiredDeclarationSet,
    WalletRequiredDeclarationSetAdmissionReturn, WalletSessionAuthPolicy,
    WalletSessionAuthPolicyAdmissionReturn, WalletSessionFormDescriptor,
    WalletSessionFormDescriptorAdmissionReturn, WalletSigningProtocol,
    WalletSigningProtocolAdmissionReturn, WalletSigningRequestFormDescriptor,
    WalletSigningRequestFormDescriptorAdmissionReturn,
};
use super::interface_error::WalletDeclarationError;

macro_rules! impl_wire_coded_closed_set {
    (
        $ty:ty,
        $ret:ty,
        $domain:expr,
        $count:expr,
        [$(($variant:ident, $name:literal, $code:literal)),+ $(,)?]
    ) => {
        impl $ty {
            /// All closed variants in strictly ascending derived `Ord` and nonzero `wire_code` order.
            pub const ALL: [Self; $count] = [$(Self::$variant),+];

            /// Returns the canonical snake-case boundary spelling for `self`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            /// Admits a boundary spelling into `Self`, refusing unrecognized text fail-closed.
            pub fn try_from_name(name: &str) -> $ret {
                for variant in Self::ALL {
                    if variant.name() == name {
                        return Ok(variant);
                    }
                }
                Err(WalletDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: name.to_owned(),
                })
            }

            /// Returns the distinct nonzero `u8` wire code for `self` (`0_u8` reserved).
            #[must_use]
            pub const fn wire_code(self) -> u8 {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// Admits a nonzero `u8` wire code into `Self`, refusing `0_u8` and unknown codes fail-closed.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                match wire_code {
                    $($code => Ok(Self::$variant),)+
                    _ => Err(WalletDeclarationError::UnknownWireCode {
                        domain: $domain,
                        wire_code,
                    }),
                }
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = WalletDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = WalletDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl_wire_coded_closed_set!(
    WalletDeclarationDomain,
    WalletDeclarationDomainAdmissionReturn,
    WalletDeclarationDomain::Domain,
    19,
    [
        (Domain, "domain", 1_u8),
        (EncodingVersion, "encoding_version", 2_u8),
        (MemberIdentifier, "member_identifier", 3_u8),
        (SigningProtocol, "signing_protocol", 4_u8),
        (OperationKind, "operation_kind", 5_u8),
        (CustodyIsolationPosture, "custody_isolation_posture", 6_u8),
        (PqAnchorRequirement, "pq_anchor_requirement", 7_u8),
        (PresenceTicketPolicy, "presence_ticket_policy", 8_u8),
        (SessionAuthPolicy, "session_auth_policy", 9_u8),
        (InputSlot, "input_slot", 10_u8),
        (OutputSlot, "output_slot", 11_u8),
        (InheritedProperty, "inherited_property", 12_u8),
        (RequiredDeclarationSet, "required_declaration_set", 13_u8),
        (CrossSlotRelation, "cross_slot_relation", 14_u8),
        (InnerFamilyKind, "inner_family_kind", 15_u8),
        (EffectPosture, "effect_posture", 16_u8),
        (CrashRepetition, "crash_repetition", 17_u8),
        (SessionForm, "session_form", 18_u8),
        (SigningRequestForm, "signing_request_form", 19_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletEncodingVersion,
    WalletEncodingVersionAdmissionReturn,
    WalletDeclarationDomain::EncodingVersion,
    1,
    [(V1, "v1", 1_u8)]
);

impl_wire_coded_closed_set!(
    WalletIdentifier,
    WalletIdentifierAdmissionReturn,
    WalletDeclarationDomain::MemberIdentifier,
    2,
    [
        (Eip1193, "eip1193", 1_u8),
        (WalletConnect, "walletconnect", 2_u8)
    ]
);

impl_wire_coded_closed_set!(
    WalletSigningProtocol,
    WalletSigningProtocolAdmissionReturn,
    WalletDeclarationDomain::SigningProtocol,
    2,
    [
        (Eip712TypedDataV4, "eip712_sign_typed_data_v4", 1_u8),
        (ChainPqCtSignIntent, "chainpq_ct_sign_intent", 2_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletOperationKind,
    WalletOperationKindAdmissionReturn,
    WalletDeclarationDomain::OperationKind,
    2,
    [
        (InspectActiveSession, "inspect_active_session", 1_u8),
        (SignExplicitNonceIntent, "sign_explicit_nonce_intent", 2_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletCustodyIsolationPosture,
    WalletCustodyIsolationPostureAdmissionReturn,
    WalletDeclarationDomain::CustodyIsolationPosture,
    1,
    [(
        SigningOnlyZeroCustodySecrets,
        "signing_only_zero_custody_secrets",
        1_u8
    )]
);

impl_wire_coded_closed_set!(
    WalletPqAnchorRequirement,
    WalletPqAnchorRequirementAdmissionReturn,
    WalletDeclarationDomain::PqAnchorRequirement,
    3,
    [
        (NotRequired, "not_required", 1_u8),
        (
            InitialOrRotatedMlDsa87,
            "initial_or_rotated_ml_dsa_87",
            2_u8
        ),
        (RotationGuardedMlDsa87, "rotation_guarded_ml_dsa_87", 3_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletPresenceTicketPolicy,
    WalletPresenceTicketPolicyAdmissionReturn,
    WalletDeclarationDomain::PresenceTicketPolicy,
    2,
    [
        (
            OptionalPublicPresenceNonce,
            "optional_public_presence_nonce",
            1_u8
        ),
        (
            MandatoryConfirmation,
            "mandatory_presence_confirmation",
            2_u8
        ),
    ]
);

impl_wire_coded_closed_set!(
    WalletSessionAuthPolicy,
    WalletSessionAuthPolicyAdmissionReturn,
    WalletDeclarationDomain::SessionAuthPolicy,
    2,
    [
        (NoTransportAuthSecret, "no_transport_auth_secret", 1_u8),
        (
            MemoryOnlyVerificationToken,
            "memory_only_verification_token",
            2_u8
        ),
    ]
);

impl_wire_coded_closed_set!(
    WalletInputSlot,
    WalletInputSlotAdmissionReturn,
    WalletDeclarationDomain::InputSlot,
    6,
    [
        (SessionBinding, "session_binding", 1_u8),
        (SigningRequest, "signing_request", 2_u8),
        (SignerKeyCommitment, "signer_key_commitment", 3_u8),
        (PqRotationAnchor, "pq_rotation_anchor", 4_u8),
        (PresenceTicket, "presence_ticket", 5_u8),
        (SessionAuthToken, "session_auth_token", 6_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletOutputSlot,
    WalletOutputSlotAdmissionReturn,
    WalletDeclarationDomain::OutputSlot,
    2,
    [
        (VerifiedSessionBinding, "verified_session_binding", 1_u8),
        (SignedIntent, "signed_intent", 2_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletInheritedProperty,
    WalletInheritedPropertyAdmissionReturn,
    WalletDeclarationDomain::InheritedProperty,
    5,
    [
        (WalletMember, "wallet_member", 1_u8),
        (Caip2Namespace, "caip2_namespace", 2_u8),
        (PrincipalForm, "principal_form", 3_u8),
        (SigningProtocol, "signing_protocol", 4_u8),
        (EmittedSignedIntentForm, "emitted_signed_intent_form", 5_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletRequiredDeclarationSet,
    WalletRequiredDeclarationSetAdmissionReturn,
    WalletDeclarationDomain::RequiredDeclarationSet,
    12,
    [
        (AcceptedOperations, "accepted_operations", 1_u8),
        (AcceptedSessionForms, "accepted_session_forms", 2_u8),
        (
            AcceptedSigningRequestForms,
            "accepted_signing_request_forms",
            3_u8
        ),
        (
            AcceptedSignerCommitmentForms,
            "accepted_signer_commitment_forms",
            4_u8
        ),
        (
            EmittedSignedIntentForms,
            "emitted_signed_intent_forms",
            5_u8
        ),
        (SupportedSigningSchemes, "supported_signing_schemes", 6_u8),
        (
            RequiredCrossSlotRelations,
            "required_cross_slot_relations",
            7_u8
        ),
        (OutputInheritanceRules, "output_inheritance_rules", 8_u8),
        (AllowedChains, "allowed_chains", 9_u8),
        (AllowedAccounts, "allowed_accounts", 10_u8),
        (AllowedContracts, "allowed_contracts", 11_u8),
        (AllowedActions, "allowed_actions", 12_u8),
    ]
);

impl_wire_coded_closed_set!(
    WalletCrossSlotRelation,
    WalletCrossSlotRelationAdmissionReturn,
    WalletDeclarationDomain::CrossSlotRelation,
    6,
    [
        (
            SessionAndRequestAgreeOnChainAndAccount,
            "session_and_request_agree_on_chain_and_account",
            1_u8
        ),
        (
            SignerCommitmentAdmitsExpectedScheme,
            "signer_commitment_admits_expected_scheme",
            2_u8
        ),
        (
            ChainPqAndRotationEnforceMlDsa87Authority,
            "chainpq_and_rotation_enforce_ml_dsa_87_authority",
            3_u8
        ),
        (
            TargetAndActionWithinHolderAccessScope,
            "target_and_action_within_holder_access_scope",
            4_u8
        ),
        (
            SingleUseAndSecretSlotsEnforceSigningOnlyIsolation,
            "single_use_and_secret_slots_enforce_signing_only_isolation",
            5_u8
        ),
        (
            SignedIntentPreservesUnsignedFieldsUnchanged,
            "signed_intent_preserves_unsigned_fields_unchanged",
            6_u8
        ),
    ]
);

impl_wire_coded_closed_set!(
    WalletInnerFamilyKind,
    WalletInnerFamilyKindAdmissionReturn,
    WalletDeclarationDomain::InnerFamilyKind,
    1,
    [(Signature, "signature", 1_u8)]
);

impl_wire_coded_closed_set!(
    WalletEffectPosture,
    WalletEffectPostureAdmissionReturn,
    WalletDeclarationDomain::EffectPosture,
    1,
    [(
        SigningOnlyNonIrreversible,
        "signing_only_non_irreversible",
        1_u8
    )]
);

impl_wire_coded_closed_set!(
    WalletCrashRepetition,
    WalletCrashRepetitionAdmissionReturn,
    WalletDeclarationDomain::CrashRepetition,
    1,
    [(
        SideEffectFreePromptRepeatable,
        "side_effect_free_prompt_repeatable",
        1_u8
    )]
);

impl_wire_coded_closed_set!(
    WalletSessionFormDescriptor,
    WalletSessionFormDescriptorAdmissionReturn,
    WalletDeclarationDomain::SessionForm,
    3,
    [
        (
            Eip1193BaseEip712,
            "wallet_session_eip1193_base_eip712",
            1_u8
        ),
        (
            WalletConnectBaseEip712,
            "wallet_session_walletconnect_base_eip712",
            2_u8
        ),
        (
            WalletConnectChainPqSignIntent,
            "wallet_session_walletconnect_chainpq_ct_sign_intent",
            3_u8
        ),
    ]
);

impl_wire_coded_closed_set!(
    WalletSigningRequestFormDescriptor,
    WalletSigningRequestFormDescriptorAdmissionReturn,
    WalletDeclarationDomain::SigningRequestForm,
    2,
    [
        (BaseEip712, "wallet_signing_request_base_eip712", 1_u8),
        (
            ChainPqSignIntent,
            "wallet_signing_request_chainpq_ct_sign_intent",
            2_u8
        ),
    ]
);
