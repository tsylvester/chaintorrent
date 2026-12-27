//! Static constants, inner `entropy-port` selection sum, sealed declaration bundle, four-slot builder signature types, and secret-free error type for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationError, EntropyDrawFormDescriptor, EntropyHandleScope,
    EntropyIdentifier, EntropyRequestFormDescriptor,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcCrossSlotRelation, IpcDeclarationError, IpcIdentifier,
    IpcInheritedPropertyKind, IpcMemberDeclaration, IpcPlanParameters, IpcPrincipalAuthMechanism,
    IpcSlotIdentifier, IpcSlotInheritanceRule, IpcSupplyChainThreatKind,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::settings::UnixSocketIpcSettings;

/// Fixed `ipc-port` family member identifier matching [`crate::settings::UNIX_SOCKET_IPC_MEMBER_IDENTIFIER`].
pub const UNIX_SOCKET_IPC_IDENTIFIER: IpcIdentifier = IpcIdentifier::UnixSocket;

/// Fixed non-irreversible side-effect posture (`false`; zero `reconcile` surface, `XA-01@v2`).
pub const UNIX_SOCKET_PERFORMS_IRREVERSIBLE_EFFECT: bool = false;

/// Fixed mandatory runtime `ValueRefusal` capability (`true`) on untrusted frames or unprivileged callers (`XA-01@v2`, `XA-02@v2`).
pub const UNIX_SOCKET_CAN_RAISE_RUNTIME_REFUSAL: bool = true;

/// Fixed post-effect refusal posture (`false`; no refusal can follow a non-existent irreversible effect).
pub const UNIX_SOCKET_REFUSAL_CAN_FOLLOW_OWN_EFFECT: bool = false;

/// Fixed inner `entropy-port` member identifier selected whenever `ControlPrincipalWithLocalPresence` escalation requires daemon-issued `XA-02@v2` `SingleUsePresenceNonce` generation.
pub const UNIX_SOCKET_INNER_ENTROPY_IDENTIFIER: EntropyIdentifier = EntropyIdentifier::Os;

/// Fixed `RO-04` correlation identifier byte width declared to the pre-run DAG fold (`32`, `XA-01@v2`).
pub const UNIX_SOCKET_REQUIRED_CORRELATION_ID_BYTES: usize = CORRELATION_ID_BYTE_LENGTH;

/// Complete mutating-envelope idempotency scope set declared to the pre-run DAG fold (`XA-01@v2`).
pub const UNIX_SOCKET_SUPPORTED_IDEMPOTENCY_SCOPES: [IdempotencyScopeKind; 5] =
    IdempotencyScopeKind::ALL;

/// Complete set of admitted caller principal identity forms (`EvmBytes20` and `ProtocolBytes64`).
pub const UNIX_SOCKET_SUPPORTED_PRINCIPAL_ID_FORMS: [PrincipalIdFormDescriptor; 2] =
    PrincipalIdFormDescriptor::ALL;

/// Complete cross-slot invariant set enforced by `ipc-port/acceptance` and the pre-run DAG fold (`XA-01@v2`, `XA-02@v2`, `XA-09@v2`).
pub const UNIX_SOCKET_REQUIRED_CROSS_SLOT_RELATIONS: [IpcCrossSlotRelation; 4] =
    IpcCrossSlotRelation::ALL;

/// Complete set of `XA-09@v2` developer-machine supply-chain threats countered by `adapter-ipc-unix-socket`.
pub const UNIX_SOCKET_COUNTERED_THREATS: [IpcSupplyChainThreatKind; 4] =
    IpcSupplyChainThreatKind::ALL;

/// Strictly ascending `Ord`-ordered set of acyclic output-slot property inheritance rules valid across all three `IpcCallerAuthorityTier` tiers.
pub const UNIX_SOCKET_OUTPUT_INHERITANCE_RULES: [IpcSlotInheritanceRule; 9] = [
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::CallerPrincipal,
        inherited_property: IpcInheritedPropertyKind::PrincipalIdentityForm,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::PresenceNonce,
        inherited_property: IpcInheritedPropertyKind::PrincipalIdentityForm,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::PresenceNonce,
        inherited_property: IpcInheritedPropertyKind::PresenceConfirmationSurface,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::PresenceReceipt,
        source_slot: IpcSlotIdentifier::PresenceNonce,
        inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::FrameSizeBound,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::CallerAuthorityTier,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::InboundFrame,
        inherited_property: IpcInheritedPropertyKind::CorrelationIdentity,
    },
    IpcSlotInheritanceRule {
        output_slot: IpcSlotIdentifier::OutboundFrame,
        source_slot: IpcSlotIdentifier::CallerPrincipal,
        inherited_property: IpcInheritedPropertyKind::CallerAuthorityTier,
    },
];

/// Closed least-authority inner `entropy-port` selection for a Unix domain socket IPC handle (`XA-02@v2`, `XA-09@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnixSocketInnerEntropySelection {
    /// Non-escalating handles (`AnyLocalCaller` or `ControlPrincipal`) wire zero inner `entropy-port` authority.
    NotRequired,
    /// Local-presence escalating handles narrow the inner `EntropyDeclaration` strictly to `[nonce_bytes, nonce_bytes]`.
    PresenceNonceDraw {
        /// Inner `EntropyDeclaration` narrowed strictly to `handle_scope`.
        scoped_declaration: EntropyDeclaration,
        /// Holder-scoped least-authority draw-width handle scope (`[nonce_bytes, nonce_bytes]`).
        handle_scope: EntropyHandleScope,
        /// Exact `FreshDraw` request form descriptor for daemon-owned presence nonce generation.
        request_form: EntropyRequestFormDescriptor,
        /// Exact `SecretRandomBytes` draw form descriptor for daemon-owned presence nonce generation.
        draw_form: EntropyDrawFormDescriptor,
        /// Memory-only `SecretFormDescriptor::EntropyDraw` matching `draw_form`.
        draw_secret_form: SecretFormDescriptor,
    },
}

/// Sealed pre-fold declaration bundle constructed exclusively by [`super::build_unix_socket_ipc_declaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketIpcDeclarationBundle {
    pub(super) member_declaration: IpcMemberDeclaration,
    pub(super) plan_parameters: IpcPlanParameters,
    pub(super) inner_entropy_selection: UnixSocketInnerEntropySelection,
    pub(super) single_use_presence_nonce_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) control_auth_mechanism: IpcPrincipalAuthMechanism,
    pub(super) control_auth_token_secret_form: Option<SecretFormDescriptor>,
    pub(super) socket_file_mode: u32,
    pub(super) socket_dir_mode: u32,
}

/// Fieldless collaborator slot for [`super::build_unix_socket_ipc_declaration`]; pre-fold assembly invokes zero runtime or OS ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketIpcDeclarationDeps {}

/// Fieldless parameter slot for [`super::build_unix_socket_ipc_declaration`]; all static member policy constants are fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketIpcDeclarationParams {}

/// Input payload pairing admitted [`UnixSocketIpcSettings`] with an optional inner [`EntropyDeclaration`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSocketIpcDeclarationPayload {
    /// Validated pre-fold Unix domain socket IPC settings from [`crate::settings`].
    pub settings: UnixSocketIpcSettings,
    /// Inner `entropy-port` member declaration (`Some` iff `max_caller_authority_tier == ControlPrincipalWithLocalPresence`).
    pub inner_entropy_declaration: Option<EntropyDeclaration>,
}

/// Two-arm return type for [`super::build_unix_socket_ipc_declaration`].
pub type UnixSocketIpcDeclarationReturn =
    Result<UnixSocketIpcDeclarationBundle, UnixSocketIpcDeclarationError>;

/// Standalone four-slot function signature for [`super::build_unix_socket_ipc_declaration`].
pub type UnixSocketIpcDeclarationFn = fn(
    &UnixSocketIpcDeclarationDeps,
    UnixSocketIpcDeclarationParams,
    UnixSocketIpcDeclarationPayload,
) -> UnixSocketIpcDeclarationReturn;

/// Secret-free uniquely owned pre-fold declaration refusal returned by [`super::build_unix_socket_ipc_declaration`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnixSocketIpcDeclarationError {
    /// `ControlPrincipalWithLocalPresence` settings were supplied without an inner `EntropyDeclaration`.
    MissingInnerEntropyDeclarationForEscalation,
    /// `AnyLocalCaller` or `ControlPrincipal` settings were supplied with an unnecessary inner `EntropyDeclaration`.
    UnexpectedInnerEntropyDeclarationWithoutEscalation {
        /// Non-escalating caller authority tier that refuses an inner `EntropyDeclaration`.
        authority_tier: IpcCallerAuthorityTier,
    },
    /// Upstream [`entropy_port::declaration`] draw-bound or handle-scope narrowing refusal preserved unchanged.
    EntropyDeclaration(EntropyDeclarationError),
    /// Upstream [`ipc_port::declaration`] member-declaration or descriptor refusal preserved unchanged.
    IpcDeclaration(IpcDeclarationError),
}
