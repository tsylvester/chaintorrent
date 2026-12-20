//! Closed-set identifier tables, canonical names, nonzero wire codes, boundary admissions, and authority-tier/mechanism rules for [`super`].

use super::interface::{
    InternalAdmissionReturn, IpcCallerAuthorityTier, IpcCallerAuthorityTierAdmissionReturn,
    IpcCrossSlotRelation, IpcCrossSlotRelationAdmissionReturn, IpcDeclarationDomain,
    IpcDeclarationDomainAdmissionReturn, IpcDeclarationError, IpcEncodingVersion,
    IpcEncodingVersionAdmissionReturn, IpcFrameDirection, IpcFrameDirectionAdmissionReturn,
    IpcIdentifier, IpcIdentifierAdmissionReturn, IpcInheritedPropertyKind,
    IpcInheritedPropertyKindAdmissionReturn, IpcPresenceConfirmationSurface,
    IpcPresenceConfirmationSurfaceAdmissionReturn, IpcPrincipalAuthMechanism,
    IpcPrincipalAuthMechanismAdmissionReturn, IpcSlotIdentifier, IpcSlotIdentifierAdmissionReturn,
    IpcSupplyChainThreatKind, IpcSupplyChainThreatKindAdmissionReturn,
};

pub(super) fn admit_by_name<T: Copy>(
    all: &[T],
    name_fn: fn(T) -> &'static str,
    domain: IpcDeclarationDomain,
    candidate: &str,
) -> InternalAdmissionReturn<T> {
    for &item in all {
        if name_fn(item) == candidate {
            return Ok(item);
        }
    }
    Err(IpcDeclarationError::UnknownIdentifierName { domain })
}

pub(super) fn admit_by_wire_code<T: Copy>(
    all: &[T],
    wire_fn: fn(T) -> u8,
    domain: IpcDeclarationDomain,
    wire_code: u8,
) -> InternalAdmissionReturn<T> {
    if wire_code == 0_u8 {
        return Err(IpcDeclarationError::UnknownWireCode { domain, wire_code });
    }
    for &item in all {
        if wire_fn(item) == wire_code {
            return Ok(item);
        }
    }
    Err(IpcDeclarationError::UnknownWireCode { domain, wire_code })
}

macro_rules! impl_closed_set_try_from {
    ($ty:ty, $ret:ty, $domain:expr) => {
        impl $ty {
            /// Admits exact canonical boundary text into this closed-set identifier.
            pub fn try_from_name(name: &str) -> $ret {
                admit_by_name(&Self::ALL, Self::name, $domain, name)
            }

            /// Admits a nonzero boundary `u8` wire code into this closed-set identifier.
            pub fn try_from_wire_code(wire_code: u8) -> $ret {
                admit_by_wire_code(&Self::ALL, Self::wire_code, $domain, wire_code)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = IpcDeclarationError;

            fn try_from(value: &str) -> $ret {
                Self::try_from_name(value)
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = IpcDeclarationError;

            fn try_from(value: u8) -> $ret {
                Self::try_from_wire_code(value)
            }
        }
    };
}

impl IpcDeclarationDomain {
    /// Complete ordered slice of all closed [`IpcDeclarationDomain`] variants (`1_u8..=17_u8`).
    pub const ALL: [Self; 17] = [
        Self::Domain,
        Self::IpcIdentifier,
        Self::EncodingVersion,
        Self::FrameDirection,
        Self::CallerAuthorityTier,
        Self::PrincipalAuthMechanism,
        Self::PresenceConfirmationSurface,
        Self::IpcOperation,
        Self::SupplyChainThreat,
        Self::SlotKind,
        Self::InheritedProperty,
        Self::CrossSlotRelation,
        Self::FrameBoundForm,
        Self::ControlPrincipalForm,
        Self::PresenceNonceForm,
        Self::PresenceReceiptForm,
        Self::FrameEnvelopeForm,
    ];

    /// Total canonical lowercase snake-case spelling for this declaration domain.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::IpcIdentifier => "ipc_identifier",
            Self::EncodingVersion => "encoding_version",
            Self::FrameDirection => "frame_direction",
            Self::CallerAuthorityTier => "caller_authority_tier",
            Self::PrincipalAuthMechanism => "principal_auth_mechanism",
            Self::PresenceConfirmationSurface => "presence_confirmation_surface",
            Self::IpcOperation => "ipc_operation",
            Self::SupplyChainThreat => "supply_chain_threat",
            Self::SlotKind => "slot_kind",
            Self::InheritedProperty => "inherited_property",
            Self::CrossSlotRelation => "cross_slot_relation",
            Self::FrameBoundForm => "frame_bound_form",
            Self::ControlPrincipalForm => "control_principal_form",
            Self::PresenceNonceForm => "presence_nonce_form",
            Self::PresenceReceiptForm => "presence_receipt_form",
            Self::FrameEnvelopeForm => "frame_envelope_form",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=17_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Domain => 1_u8,
            Self::IpcIdentifier => 2_u8,
            Self::EncodingVersion => 3_u8,
            Self::FrameDirection => 4_u8,
            Self::CallerAuthorityTier => 5_u8,
            Self::PrincipalAuthMechanism => 6_u8,
            Self::PresenceConfirmationSurface => 7_u8,
            Self::IpcOperation => 8_u8,
            Self::SupplyChainThreat => 9_u8,
            Self::SlotKind => 10_u8,
            Self::InheritedProperty => 11_u8,
            Self::CrossSlotRelation => 12_u8,
            Self::FrameBoundForm => 13_u8,
            Self::ControlPrincipalForm => 14_u8,
            Self::PresenceNonceForm => 15_u8,
            Self::PresenceReceiptForm => 16_u8,
            Self::FrameEnvelopeForm => 17_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcDeclarationDomain,
    IpcDeclarationDomainAdmissionReturn,
    IpcDeclarationDomain::Domain
);

impl IpcIdentifier {
    /// Complete ordered slice of both closed [`IpcIdentifier`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::UnixSocket, Self::NamedPipe];

    /// Total canonical lowercase snake-case spelling (`"unix_socket"` or `"named_pipe"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnixSocket => "unix_socket",
            Self::NamedPipe => "named_pipe",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnixSocket => 1_u8,
            Self::NamedPipe => 2_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcIdentifier,
    IpcIdentifierAdmissionReturn,
    IpcDeclarationDomain::IpcIdentifier
);

impl IpcEncodingVersion {
    /// Complete ordered slice of all closed [`IpcEncodingVersion`] variants (`1_u8`).
    pub const ALL: [Self; 1] = [Self::V1];

    /// Total canonical lowercase spelling (`"v1"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::V1 => 1_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcEncodingVersion,
    IpcEncodingVersionAdmissionReturn,
    IpcDeclarationDomain::EncodingVersion
);

impl IpcFrameDirection {
    /// Complete ordered slice of both closed [`IpcFrameDirection`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::Inbound, Self::Outbound];

    /// Total canonical lowercase spelling (`"inbound"` or `"outbound"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Inbound => 1_u8,
            Self::Outbound => 2_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcFrameDirection,
    IpcFrameDirectionAdmissionReturn,
    IpcDeclarationDomain::FrameDirection
);

impl IpcCallerAuthorityTier {
    /// Complete ordered slice of all three closed [`IpcCallerAuthorityTier`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::AnyLocalCaller,
        Self::ControlPrincipal,
        Self::ControlPrincipalWithLocalPresence,
    ];

    /// Total canonical lowercase snake-case spelling for this caller authority tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AnyLocalCaller => "any_local_caller",
            Self::ControlPrincipal => "control_principal",
            Self::ControlPrincipalWithLocalPresence => "control_principal_with_local_presence",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::AnyLocalCaller => 1_u8,
            Self::ControlPrincipal => 2_u8,
            Self::ControlPrincipalWithLocalPresence => 3_u8,
        }
    }

    /// Returns `true` iff `self` meets or exceeds `required` in the monotonic privilege order (`AnyLocalCaller < ControlPrincipal < ControlPrincipalWithLocalPresence`).
    #[must_use]
    pub const fn satisfies_required_tier(self, required: Self) -> bool {
        match (self, required) {
            (Self::AnyLocalCaller, Self::AnyLocalCaller)
            | (Self::ControlPrincipal, Self::AnyLocalCaller | Self::ControlPrincipal)
            | (
                Self::ControlPrincipalWithLocalPresence,
                Self::AnyLocalCaller
                | Self::ControlPrincipal
                | Self::ControlPrincipalWithLocalPresence,
            ) => true,
            (
                Self::AnyLocalCaller,
                Self::ControlPrincipal | Self::ControlPrincipalWithLocalPresence,
            )
            | (Self::ControlPrincipal, Self::ControlPrincipalWithLocalPresence) => false,
        }
    }
}
impl_closed_set_try_from!(
    IpcCallerAuthorityTier,
    IpcCallerAuthorityTierAdmissionReturn,
    IpcDeclarationDomain::CallerAuthorityTier
);

impl IpcPrincipalAuthMechanism {
    /// Complete ordered slice of all three closed [`IpcPrincipalAuthMechanism`] variants (`1_u8..=3_u8`).
    pub const ALL: [Self; 3] = [
        Self::UnauthenticatedLocal,
        Self::OsPeerCredentials,
        Self::UserOnlyTokenFile,
    ];

    /// Total canonical lowercase snake-case spelling for this authentication mechanism.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnauthenticatedLocal => "unauthenticated_local",
            Self::OsPeerCredentials => "os_peer_credentials",
            Self::UserOnlyTokenFile => "user_only_token_file",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnauthenticatedLocal => 1_u8,
            Self::OsPeerCredentials => 2_u8,
            Self::UserOnlyTokenFile => 3_u8,
        }
    }

    /// Returns `true` iff this authentication mechanism admits callers exercising `tier`.
    #[must_use]
    pub const fn admits_authority_tier(self, tier: IpcCallerAuthorityTier) -> bool {
        match (self, tier) {
            (Self::UnauthenticatedLocal, IpcCallerAuthorityTier::AnyLocalCaller)
            | (
                Self::OsPeerCredentials | Self::UserOnlyTokenFile,
                IpcCallerAuthorityTier::AnyLocalCaller
                | IpcCallerAuthorityTier::ControlPrincipal
                | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            ) => true,
            (
                Self::UnauthenticatedLocal,
                IpcCallerAuthorityTier::ControlPrincipal
                | IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            ) => false,
        }
    }

    /// Returns `true` solely for [`Self::UserOnlyTokenFile`], which mandates a memory-only `VerificationSecret` auth token.
    #[must_use]
    pub const fn requires_secret_token(self) -> bool {
        match self {
            Self::UnauthenticatedLocal | Self::OsPeerCredentials => false,
            Self::UserOnlyTokenFile => true,
        }
    }
}
impl_closed_set_try_from!(
    IpcPrincipalAuthMechanism,
    IpcPrincipalAuthMechanismAdmissionReturn,
    IpcDeclarationDomain::PrincipalAuthMechanism
);

impl IpcPresenceConfirmationSurface {
    /// Complete ordered slice of both closed [`IpcPresenceConfirmationSurface`] variants (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::DaemonDesktopDialog, Self::PlatformNativePrompt];

    /// Total canonical lowercase snake-case spelling for this interactive confirmation surface.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DaemonDesktopDialog => "daemon_desktop_dialog",
            Self::PlatformNativePrompt => "platform_native_prompt",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8` or `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DaemonDesktopDialog => 1_u8,
            Self::PlatformNativePrompt => 2_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcPresenceConfirmationSurface,
    IpcPresenceConfirmationSurfaceAdmissionReturn,
    IpcDeclarationDomain::PresenceConfirmationSurface
);

impl IpcSupplyChainThreatKind {
    /// Complete ordered slice of all four closed [`IpcSupplyChainThreatKind`] variants (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::SameUserProcessEscalation,
        Self::LocalPrivilegeEscalation,
        Self::UntrustedFrameAbuse,
        Self::PresenceReplayOrForgery,
    ];

    /// Total canonical lowercase snake-case spelling for this `XA-09` supply-chain threat.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SameUserProcessEscalation => "same_user_process_escalation",
            Self::LocalPrivilegeEscalation => "local_privilege_escalation",
            Self::UntrustedFrameAbuse => "untrusted_frame_abuse",
            Self::PresenceReplayOrForgery => "presence_replay_or_forgery",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SameUserProcessEscalation => 1_u8,
            Self::LocalPrivilegeEscalation => 2_u8,
            Self::UntrustedFrameAbuse => 3_u8,
            Self::PresenceReplayOrForgery => 4_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcSupplyChainThreatKind,
    IpcSupplyChainThreatKindAdmissionReturn,
    IpcDeclarationDomain::SupplyChainThreat
);

impl IpcSlotIdentifier {
    /// Complete ordered slice of all five closed [`IpcSlotIdentifier`] variants (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::InboundFrame,
        Self::CallerPrincipal,
        Self::PresenceNonce,
        Self::PresenceReceipt,
        Self::OutboundFrame,
    ];

    /// Total canonical lowercase snake-case spelling for this named IPC slot.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InboundFrame => "inbound_frame",
            Self::CallerPrincipal => "caller_principal",
            Self::PresenceNonce => "presence_nonce",
            Self::PresenceReceipt => "presence_receipt",
            Self::OutboundFrame => "outbound_frame",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InboundFrame => 1_u8,
            Self::CallerPrincipal => 2_u8,
            Self::PresenceNonce => 3_u8,
            Self::PresenceReceipt => 4_u8,
            Self::OutboundFrame => 5_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcSlotIdentifier,
    IpcSlotIdentifierAdmissionReturn,
    IpcDeclarationDomain::SlotKind
);

impl IpcInheritedPropertyKind {
    /// Complete ordered slice of all five closed [`IpcInheritedPropertyKind`] variants (`1_u8..=5_u8`).
    pub const ALL: [Self; 5] = [
        Self::FrameSizeBound,
        Self::CallerAuthorityTier,
        Self::PrincipalIdentityForm,
        Self::PresenceConfirmationSurface,
        Self::CorrelationIdentity,
    ];

    /// Total canonical lowercase snake-case spelling for this inherited property tag.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FrameSizeBound => "frame_size_bound",
            Self::CallerAuthorityTier => "caller_authority_tier",
            Self::PrincipalIdentityForm => "principal_identity_form",
            Self::PresenceConfirmationSurface => "presence_confirmation_surface",
            Self::CorrelationIdentity => "correlation_identity",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=5_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::FrameSizeBound => 1_u8,
            Self::CallerAuthorityTier => 2_u8,
            Self::PrincipalIdentityForm => 3_u8,
            Self::PresenceConfirmationSurface => 4_u8,
            Self::CorrelationIdentity => 5_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcInheritedPropertyKind,
    IpcInheritedPropertyKindAdmissionReturn,
    IpcDeclarationDomain::InheritedProperty
);

impl IpcCrossSlotRelation {
    /// Complete ordered slice of all four closed [`IpcCrossSlotRelation`] variants (`1_u8..=4_u8`).
    pub const ALL: [Self; 4] = [
        Self::InboundFrameTierBoundedByCallerPrincipal,
        Self::PresenceRequiredFrameRequiresNonceAndReceipt,
        Self::PresenceReceiptMatchesCallerPrincipalForm,
        Self::OutboundFrameBoundedByDeclaredCeiling,
    ];

    /// Total canonical lowercase snake-case spelling for this cross-slot relation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InboundFrameTierBoundedByCallerPrincipal => {
                "inbound_frame_tier_bounded_by_caller_principal"
            }
            Self::PresenceRequiredFrameRequiresNonceAndReceipt => {
                "presence_required_frame_requires_nonce_and_receipt"
            }
            Self::PresenceReceiptMatchesCallerPrincipalForm => {
                "presence_receipt_matches_caller_principal_form"
            }
            Self::OutboundFrameBoundedByDeclaredCeiling => {
                "outbound_frame_bounded_by_declared_ceiling"
            }
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=4_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::InboundFrameTierBoundedByCallerPrincipal => 1_u8,
            Self::PresenceRequiredFrameRequiresNonceAndReceipt => 2_u8,
            Self::PresenceReceiptMatchesCallerPrincipalForm => 3_u8,
            Self::OutboundFrameBoundedByDeclaredCeiling => 4_u8,
        }
    }
}
impl_closed_set_try_from!(
    IpcCrossSlotRelation,
    IpcCrossSlotRelationAdmissionReturn,
    IpcDeclarationDomain::CrossSlotRelation
);
