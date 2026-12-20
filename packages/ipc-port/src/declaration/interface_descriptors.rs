//! Closed bounded form descriptors, validated endpoint label, slot inheritance rule, plan parameters, and static member declaration types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    IpcCallerAuthorityTier, IpcCrossSlotRelation, IpcDeclarationError, IpcFrameDirection,
    IpcIdentifier, IpcInheritedPropertyKind, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcSlotIdentifier, IpcSupplyChainThreatKind,
};

/// Closed bounded pre-parse frame size and inbound queue-depth form descriptor (`XA-01`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, BRANCH-FRAME-BOUND-VALIDATE-VALID, BRANCH-PRE-PARSE-CHECK-ADMITTED, BRANCH-PRE-PARSE-CHECK-EXCEEDS-BOUND
/// // Contract: IpcFrameBoundFormDescriptor validates bounds and enforces pre-parse frame size ceilings before parsing.
/// // Arrange: a bounded descriptor with 512-byte inbound ceiling and 64-entry inbound queue depth.
/// // Act: validate the descriptor and check 512-byte vs 513-byte inbound frames.
/// // Assert: 512 bytes is admitted while 513 bytes fails with FrameSizeExceedsPreParseBound.
/// use ipc_port::declaration::{
///     IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
///     PreParseFrameSizeCheckParams,
/// };
///
/// // Arrange
/// let bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
///     max_inbound_frame_bytes: 512,
///     max_outbound_frame_bytes: 512,
///     max_inbound_queue_depth: 64,
/// }
/// .validate()?;
///
/// // Act
/// let admitted = bound.check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
///     direction: IpcFrameDirection::Inbound,
///     declared_frame_bytes: 512,
/// })?;
/// let refused = bound.check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
///     direction: IpcFrameDirection::Inbound,
///     declared_frame_bytes: 513,
/// });
///
/// // Assert
/// assert_eq!(admitted, 512);
/// assert_eq!(
///     refused,
///     Err(IpcDeclarationError::FrameSizeExceedsPreParseBound {
///         direction: IpcFrameDirection::Inbound,
///         actual_bytes: 513,
///         max_bound_bytes: 512,
///     })
/// );
/// Ok::<(), IpcDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcFrameBoundFormDescriptor {
    /// Big-endian length-prefixed bounded IPC framing with bounded inbound queue depth (`"length_prefixed_bounded_frame"`, `1_u8`).
    LengthPrefixedBoundedFrame {
        /// Maximum admitted inbound wire frame length in bytes (`256..=1_048_576`).
        max_inbound_frame_bytes: u32,
        /// Maximum admitted outbound wire frame length in bytes (`256..=1_048_576`).
        max_outbound_frame_bytes: u32,
        /// Maximum bounded depth of outside-fed inbound IPC frame queues (`1..=1_024`).
        max_inbound_queue_depth: u16,
    },
}

/// Parameters evaluated by [`IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreParseFrameSizeCheckParams {
    /// Direction of the wire frame being size-checked before parsing.
    pub direction: IpcFrameDirection,
    /// Declared length prefix or raw frame byte count checked strictly before parsing.
    pub declared_frame_bytes: u32,
}

/// Two-arm validation return type for [`IpcFrameBoundFormDescriptor::validate`].
pub type IpcFrameBoundValidationReturn = Result<IpcFrameBoundFormDescriptor, IpcDeclarationError>;

/// Two-arm pre-parse frame size admission return type for [`IpcFrameBoundFormDescriptor::check_pre_parse_frame_size`].
pub type PreParseFrameSizeCheckReturn = Result<u32, IpcDeclarationError>;

/// Closed bounded control-principal authentication and privilege-ceiling form descriptor (`XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcControlPrincipalFormDescriptor {
    /// Unauthenticated local package caller limited strictly to [`IpcCallerAuthorityTier::AnyLocalCaller`] (`"package_caller_only"`, `1_u8`).
    PackageCallerOnly,
    /// Authenticated control principal verified by installing-user OS peer credentials (`"control_principal_peer_creds"`, `2_u8`).
    ControlPrincipalPeerCreds {
        /// Closed form descriptor of the bound caller [`protocol_products::deployment_identity::PrincipalId`].
        principal_form: PrincipalIdFormDescriptor,
        /// Whether this peer-credential caller may escalate to [`IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`].
        allows_local_presence_escalation: bool,
    },
    /// Authenticated control principal verified by a holder-permissioned user-only token file (`"control_principal_token_file"`, `3_u8`).
    ControlPrincipalTokenFile {
        /// Closed form descriptor of the bound caller [`protocol_products::deployment_identity::PrincipalId`].
        principal_form: PrincipalIdFormDescriptor,
        /// Memory-only `SecretMaterialKind::VerificationSecret` form descriptor (`32..=64` bytes).
        token_secret_form: SecretFormDescriptor,
        /// Whether this token-file caller may escalate to [`IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence`].
        allows_local_presence_escalation: bool,
    },
}

/// Two-arm validation return type for [`IpcControlPrincipalFormDescriptor::validate`].
pub type IpcControlPrincipalFormValidationReturn =
    Result<IpcControlPrincipalFormDescriptor, IpcDeclarationError>;

/// Closed bounded single-use `XA-02` local-presence confirmation nonce form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPresenceNonceFormDescriptor {
    /// Daemon-issued pending single-use presence confirmation nonce (`"daemon_issued_pending_nonce"`, `1_u8`).
    DaemonIssuedPendingNonce {
        /// Declared raw nonce byte length bounded to `32..=64`.
        nonce_byte_length: usize,
        /// Maximum interactive confirmation TTL in milliseconds bounded to `5_000..=300_000`.
        max_ttl_millis: u64,
        /// Closed form descriptor of the bound control principal.
        principal_form: PrincipalIdFormDescriptor,
        /// Daemon-owned interactive confirmation surface permitted to confirm this nonce.
        allowed_surface: IpcPresenceConfirmationSurface,
    },
}

/// Two-arm validation return type for [`IpcPresenceNonceFormDescriptor::validate`].
pub type IpcPresenceNonceFormValidationReturn =
    Result<IpcPresenceNonceFormDescriptor, IpcDeclarationError>;

/// Two-arm exact canonical byte-length return type for [`IpcPresenceNonceFormDescriptor::encoded_byte_length`].
pub type IpcPresenceNonceEncodedLengthReturn = Result<usize, IpcDeclarationError>;

/// Two-arm single-use form-projection return type for [`IpcPresenceNonceFormDescriptor::single_use_form_descriptor`].
pub type IpcPresenceNonceSingleUseFormReturn = Result<SingleUseFormDescriptor, IpcDeclarationError>;

/// Closed bounded daemon-confirmed `XA-02` local-presence receipt form descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcPresenceReceiptFormDescriptor {
    /// Daemon-confirmed presence receipt binding caller principal form and interactive surface (`"daemon_confirmed_presence_receipt"`, `1_u8`).
    DaemonConfirmedPresenceReceipt {
        /// Closed form descriptor of the confirmed caller principal.
        principal_form: PrincipalIdFormDescriptor,
        /// Daemon-owned interactive confirmation surface that produced the receipt.
        confirmation_surface: IpcPresenceConfirmationSurface,
    },
}

/// Two-arm exact canonical byte-length return type for [`IpcPresenceReceiptFormDescriptor::encoded_byte_length`].
pub type IpcPresenceReceiptEncodedLengthReturn = Result<usize, IpcDeclarationError>;

/// Closed bounded canonical IPC frame envelope form descriptor (`XA-01`, `XA-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpcFrameEnvelopeFormDescriptor {
    /// Framed local IPC operation envelope binding direction, frame ceiling, authority tier, and idempotency-key policy (`"framed_operation_envelope"`, `1_u8`).
    FramedOperationEnvelope {
        /// Direction (`Inbound` or `Outbound`) of the framed envelope.
        direction: IpcFrameDirection,
        /// Pre-parse frame size and queue-depth bound governing this envelope.
        frame_bound: IpcFrameBoundFormDescriptor,
        /// Least-authority caller tier required on this envelope form.
        authority_tier: IpcCallerAuthorityTier,
        /// Whether operations carried by this envelope form require an issue-time `StageIdempotencyKey`.
        requires_idempotency_key: bool,
    },
}

/// Two-arm validation return type for [`IpcFrameEnvelopeFormDescriptor::validate`].
pub type IpcFrameEnvelopeFormValidationReturn =
    Result<IpcFrameEnvelopeFormDescriptor, IpcDeclarationError>;

/// Constructor parameters for [`IpcEndpointLabel::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcEndpointLabelConstructorParams {
    /// Candidate logical ASCII endpoint label (`1..=128` bytes in `[a-zA-Z0-9._-]`, no leading/trailing `.` or `..`).
    pub label: String,
}

/// Validated non-empty canonical ASCII logical IPC endpoint label refusing path traversal and control bytes (`XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-09, BRANCH-ENDPOINT-LABEL-VALID, BRANCH-ENDPOINT-LABEL-TRAVERSAL
/// // Contract: IpcEndpointLabel admits canonical ASCII endpoint labels and refuses path traversal segments.
/// // Arrange: valid "chaintorrent.daemon-v1" and traversal "daemon..ipc" candidates.
/// // Act: call IpcEndpointLabel::try_new on both candidates.
/// // Assert: valid candidate returns Ok preserving as_str() and traversal candidate fails with EndpointLabelTraversalRefused.
/// use ipc_port::declaration::{
///     IpcDeclarationError, IpcEndpointLabel, IpcEndpointLabelConstructorParams,
/// };
///
/// // Arrange & Act
/// let label = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
///     label: "chaintorrent.daemon-v1".to_owned(),
/// })?;
/// let traversal = IpcEndpointLabel::try_new(IpcEndpointLabelConstructorParams {
///     label: "daemon..ipc".to_owned(),
/// });
///
/// // Assert
/// assert_eq!(label.as_str(), "chaintorrent.daemon-v1");
/// assert_eq!(traversal, Err(IpcDeclarationError::EndpointLabelTraversalRefused));
/// Ok::<(), IpcDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcEndpointLabel {
    pub(super) label: String,
}

/// Two-arm validation return type for [`IpcEndpointLabel::try_new`].
pub type IpcEndpointLabelReturn = Result<IpcEndpointLabel, IpcDeclarationError>;

/// Declarative slot-to-slot form property inheritance rule carried by [`IpcMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcSlotInheritanceRule {
    /// Target output slot (`OutboundFrame` or `PresenceReceipt`).
    pub output_slot: IpcSlotIdentifier,
    /// Upstream input slot (`!= OutboundFrame` and `!= output_slot`).
    pub source_slot: IpcSlotIdentifier,
    /// Inherited form property propagated from `source_slot` to `output_slot`.
    pub inherited_property: IpcInheritedPropertyKind,
}

/// Constructor parameters for [`IpcPlanParameters::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPlanParametersConstructorParams {
    /// Validated logical endpoint label for the handle.
    pub endpoint_label: IpcEndpointLabel,
    /// Validated pre-parse frame size and inbound queue-depth bound.
    pub frame_bound: IpcFrameBoundFormDescriptor,
    /// Non-empty set of operations permitted on this handle, each within `max_caller_authority_tier`.
    pub allowed_operations: BTreeSet<IpcOperationIdentifier>,
    /// Maximum caller authority tier granted to this handle.
    pub max_caller_authority_tier: IpcCallerAuthorityTier,
    /// Required daemon-owned presence confirmation surfaces (non-empty iff `ControlPrincipalWithLocalPresence`).
    pub required_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
    /// Interactive presence confirmation TTL in milliseconds (`Some(5_000..=300_000)` iff `ControlPrincipalWithLocalPresence`).
    pub presence_ttl_millis: Option<u64>,
    /// Per-call process-boundary deadline in milliseconds (`100..=60_000`).
    pub request_deadline_millis: u64,
}

/// Validated handle-scoped IPC plan parameters enforcing least authority, bounded frames, and bounded deadlines (`XA-01`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcPlanParameters {
    pub(super) endpoint_label: IpcEndpointLabel,
    pub(super) frame_bound: IpcFrameBoundFormDescriptor,
    pub(super) allowed_operations: BTreeSet<IpcOperationIdentifier>,
    pub(super) max_caller_authority_tier: IpcCallerAuthorityTier,
    pub(super) required_presence_surfaces: BTreeSet<IpcPresenceConfirmationSurface>,
    pub(super) presence_ttl_millis: Option<u64>,
    pub(super) request_deadline_millis: u64,
}

/// Two-arm validation return type for [`IpcPlanParameters::try_new`].
pub type IpcPlanParametersReturn = Result<IpcPlanParameters, IpcDeclarationError>;

/// Constructor parameters for [`IpcMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcMemberDeclarationConstructorParams {
    /// Closed `ipc-port` family member identifier (`UnixSocket` or `NamedPipe`).
    pub member_id: IpcIdentifier,
    /// Non-empty set of validated pre-parse frame bound form descriptors accepted by this member.
    pub accepted_frame_bounds: BTreeSet<IpcFrameBoundFormDescriptor>,
    /// Non-empty set of validated control-principal form descriptors accepted by this member.
    pub accepted_principal_forms: BTreeSet<IpcControlPrincipalFormDescriptor>,
    /// Validated single-use presence-nonce form descriptors (non-empty whenever any principal form allows escalation).
    pub accepted_presence_nonce_forms: BTreeSet<IpcPresenceNonceFormDescriptor>,
    /// Validated presence-receipt form descriptors (non-empty whenever any principal form allows escalation).
    pub accepted_presence_receipt_forms: BTreeSet<IpcPresenceReceiptFormDescriptor>,
    /// Non-empty set of validated outbound frame envelope form descriptors emitted by this member.
    pub emitted_outbound_frame_forms: BTreeSet<IpcFrameEnvelopeFormDescriptor>,
    /// Non-empty set of local IPC operations supported by this member.
    pub supported_operations: BTreeSet<IpcOperationIdentifier>,
    /// Required cross-slot relations covering every [`IpcCrossSlotRelation::ALL`] invariant.
    pub required_cross_slot_relations: BTreeSet<IpcCrossSlotRelation>,
    /// Non-empty set of acyclic slot-to-slot form property inheritance rules targeting output slots.
    pub output_inheritance_rules: BTreeSet<IpcSlotInheritanceRule>,
    /// Countered `XA-09` supply-chain threats covering every [`IpcSupplyChainThreatKind::ALL`] surface.
    pub countered_threats: BTreeSet<IpcSupplyChainThreatKind>,
    /// Must be `false`: `ipc-port` members never perform irreversible effects.
    pub performs_irreversible_effect: bool,
    /// Must be `true`: `ipc-port` members always admit runtime `ValueRefusal`.
    pub can_raise_runtime_refusal: bool,
    /// Must be `false`: no refusal can follow a non-existent irreversible effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Validated static `ipc-port` family member declaration consumed by sibling folders, adapters, and `plan-orchestrator` (`XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcMemberDeclaration {
    pub(super) member_id: IpcIdentifier,
    pub(super) accepted_frame_bounds: BTreeSet<IpcFrameBoundFormDescriptor>,
    pub(super) accepted_principal_forms: BTreeSet<IpcControlPrincipalFormDescriptor>,
    pub(super) accepted_presence_nonce_forms: BTreeSet<IpcPresenceNonceFormDescriptor>,
    pub(super) accepted_presence_receipt_forms: BTreeSet<IpcPresenceReceiptFormDescriptor>,
    pub(super) emitted_outbound_frame_forms: BTreeSet<IpcFrameEnvelopeFormDescriptor>,
    pub(super) supported_operations: BTreeSet<IpcOperationIdentifier>,
    pub(super) required_cross_slot_relations: BTreeSet<IpcCrossSlotRelation>,
    pub(super) output_inheritance_rules: BTreeSet<IpcSlotInheritanceRule>,
    pub(super) countered_threats: BTreeSet<IpcSupplyChainThreatKind>,
    pub(super) performs_irreversible_effect: bool,
    pub(super) can_raise_runtime_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}

/// Two-arm validation return type for [`IpcMemberDeclaration::try_new`].
pub type IpcMemberDeclarationReturn = Result<IpcMemberDeclaration, IpcDeclarationError>;
