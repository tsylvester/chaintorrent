//! Public collaborator, parameter, payload, accepted-form, composition-refusal, and signature-alias surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcCrossSlotRelation,
    IpcDeclarationError, IpcFrameBoundFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcIdentifier, IpcMemberDeclaration, IpcOperationIdentifier,
    IpcPlanParameters, IpcPresenceConfirmationSurface, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    IpcSlotInheritanceRule, IpcSupplyChainThreatKind,
};

/// Fieldless collaborator handle for [`super::accept_ipc_forms`], holding zero unused port handles because form acceptance is pure over declarations, plan parameters, and form descriptors alone (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcAcceptanceDeps;

/// Static member-selection, member-declaration, and handle plan-parameter inputs for [`super::accept_ipc_forms`] (`IC-05`, `XA-01`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcAcceptanceParams {
    /// Plan-selected closed `ipc-port` member identifier (`UnixSocket` or `NamedPipe`).
    pub selected_member: IpcIdentifier,
    /// Validated static member declaration for the selected `ipc-port` member.
    pub declaration: IpcMemberDeclaration,
    /// Validated handle-scoped IPC plan parameters governing frame bounds, operations, authority ceiling, and presence confirmation.
    pub plan_params: IpcPlanParameters,
}

/// Per-slot input form descriptors evaluated by [`super::accept_ipc_forms`] prior to DAG fold admission or untrusted receipt decoding (`IC-05`, `XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcAcceptancePayload {
    /// Form descriptor for [`IpcSlotIdentifier::InboundFrame`].
    pub inbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    /// Form descriptor for [`IpcSlotIdentifier::CallerPrincipal`].
    pub caller_principal_form: IpcControlPrincipalFormDescriptor,
    /// Optional form descriptor for [`IpcSlotIdentifier::PresenceNonce`] (required iff `ControlPrincipalWithLocalPresence`).
    pub presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>,
    /// Optional form descriptor for [`IpcSlotIdentifier::PresenceReceipt`] (required iff `ControlPrincipalWithLocalPresence`).
    pub presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
}

/// Computed accepted input, cross-slot, and emitted outbound form descriptors returned directly by [`super::accept_ipc_forms`] (`IC-05`, `XA-01`, `XA-02`, `XA-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpcAcceptedForms {
    /// Plan-selected and declaration-verified `ipc-port` member identifier.
    pub selected_member: IpcIdentifier,
    /// Admitted pre-parse frame size and inbound queue-depth bound descriptor.
    pub accepted_frame_bound: IpcFrameBoundFormDescriptor,
    /// Admitted `Inbound` frame envelope form descriptor ready for receipt decoding.
    pub accepted_inbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    /// Admitted caller control-principal form descriptor ready for receipt decoding.
    pub accepted_caller_principal_form: IpcControlPrincipalFormDescriptor,
    /// Bound caller [`PrincipalIdFormDescriptor`] (`None` for `PackageCallerOnly`, `Some(_)` for control-principal forms).
    pub accepted_principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Bound memory-only `VerificationSecret` [`SecretFormDescriptor`] (`Some(_)` solely for `ControlPrincipalTokenFile`).
    pub accepted_token_secret_form: Option<SecretFormDescriptor>,
    /// Admitted daemon-issued pending presence-nonce form descriptor when local-presence escalation is active.
    pub accepted_presence_nonce_form: Option<IpcPresenceNonceFormDescriptor>,
    /// Derived `SingleUseFormDescriptor::PublicUnscoped` form for single-consumer DAG fold tracking and pre-effect recovery.
    pub accepted_presence_nonce_single_use_form: Option<SingleUseFormDescriptor>,
    /// Admitted daemon-confirmed presence-receipt form descriptor when local-presence escalation is active.
    pub accepted_presence_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
    /// Agreed and plan-admitted daemon-owned interactive confirmation surface when local-presence escalation is active.
    pub accepted_presence_surface: Option<IpcPresenceConfirmationSurface>,
    /// Uniquely resolved ceiling-bounded [`IpcSlotIdentifier::OutboundFrame`] form descriptor for downstream DAG propagation.
    pub emitted_outbound_frame_form: IpcFrameEnvelopeFormDescriptor,
    /// Non-empty subset of `plan_params.allowed_operations()` compatible with the inbound frame's authority tier and mutation-key policy and supported by `declaration`.
    pub admitted_operations: BTreeSet<IpcOperationIdentifier>,
    /// Fixed required correlation identifier byte width (`CORRELATION_ID_BYTE_LENGTH`).
    pub required_correlation_id_byte_length: usize,
    /// Admitted [`IdempotencyScopeKind`] set (`IdempotencyScopeKind::ALL` when `requires_idempotency_key` is `true`, empty otherwise).
    pub admitted_idempotency_scopes: BTreeSet<IdempotencyScopeKind>,
    /// Verified `ipc-port` cross-slot invariants enforced by acceptance.
    pub verified_cross_slot_relations: BTreeSet<IpcCrossSlotRelation>,
    /// Active `OutboundFrame` (and, under local presence, `PresenceReceipt`) slot-to-slot inheritance rules verified by acceptance.
    pub verified_inheritance_rules: BTreeSet<IpcSlotInheritanceRule>,
    /// Countered `XA-09` developer-machine supply-chain threat surfaces carried by the admitted member declaration.
    pub countered_threats: BTreeSet<IpcSupplyChainThreatKind>,
}

/// Distinct, secret-free, thread-safe pre-run DAG fold and pre-decode form-composition refusal returned directly by [`super::accept_ipc_forms`] (`IC-05`, `XA-01`, `XA-02`, `XA-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, XA-01, XA-02, XA-09, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: IpcCompositionRefusal formats secret-free diagnostics and returns Some(inner) from Error::source solely for Declaration.
/// // Arrange: one direct MemberIdentifierMismatch refusal and one Declaration refusal wrapping EmptyFrame.
/// // Act: format both refusals through Display and inspect std::error::Error::source on each.
/// // Assert: Display uses canonical identifier names, direct refusal source is None, and Declaration source downcasts to EmptyFrame.
/// use std::error::Error;
/// use ipc_port::acceptance::IpcCompositionRefusal;
/// use ipc_port::declaration::{IpcDeclarationError, IpcIdentifier};
///
/// // Arrange
/// let mismatch = IpcCompositionRefusal::MemberIdentifierMismatch {
///     selected_member: IpcIdentifier::UnixSocket,
///     declared_member: IpcIdentifier::NamedPipe,
/// };
/// let wrapped = IpcCompositionRefusal::Declaration(IpcDeclarationError::EmptyFrame);
///
/// // Act
/// let mismatch_text = mismatch.to_string();
/// let wrapped_text = wrapped.to_string();
/// let mismatch_source = mismatch.source();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|err| err.downcast_ref::<IpcDeclarationError>());
///
/// // Assert
/// assert!(mismatch_text.contains("unix_socket"));
/// assert!(mismatch_text.contains("named_pipe"));
/// assert!(wrapped_text.contains("ipc frame length cannot be zero"));
/// assert!(mismatch_source.is_none());
/// assert_eq!(wrapped_source, Some(&IpcDeclarationError::EmptyFrame));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpcCompositionRefusal {
    /// Plan-selected `IpcIdentifier` disagreed with `declaration.member_id()`.
    MemberIdentifierMismatch {
        /// Plan-selected member identifier.
        selected_member: IpcIdentifier,
        /// Member identifier carried by the supplied declaration.
        declared_member: IpcIdentifier,
    },
    /// Lowest-ordered operation in `plan_params.allowed_operations()` is unsupported by `declaration.supported_operations()`.
    UnsupportedPlanOperation {
        /// Selected member identifier whose declaration omitted `operation`.
        member_id: IpcIdentifier,
        /// Lowest-ordered unsupported local IPC operation identifier.
        operation: IpcOperationIdentifier,
    },
    /// Stage's configured `plan_params.frame_bound()` is absent from `declaration.accepted_frame_bounds()`.
    UnacceptedPlanFrameBound {
        /// Unaccepted pre-parse frame size and queue-depth bound descriptor.
        frame_bound: IpcFrameBoundFormDescriptor,
    },
    /// Upstream [`IpcDeclarationError`] surfaced unchanged while validating input descriptors or deriving single-use forms.
    Declaration(IpcDeclarationError),
    /// `InboundFrame` slot received a frame envelope descriptor carrying a direction other than [`IpcFrameDirection::Inbound`].
    InboundSlotDirectionMismatch {
        /// Offending frame direction presented in the `InboundFrame` slot.
        actual_direction: IpcFrameDirection,
    },
    /// `InboundFrame` envelope form's `frame_bound()` disagreed with `plan_params.frame_bound()`.
    InboundFrameBoundMismatch {
        /// Stage's admitted pre-parse frame bound from `plan_params`.
        expected_frame_bound: IpcFrameBoundFormDescriptor,
        /// Offending frame bound carried by `inbound_frame_form`.
        actual_frame_bound: IpcFrameBoundFormDescriptor,
    },
    /// `CallerPrincipal` form descriptor is absent from `declaration.accepted_principal_forms()`.
    UnacceptedCallerPrincipalForm {
        /// Unaccepted caller principal form descriptor.
        principal_form: IpcControlPrincipalFormDescriptor,
    },
    /// `InboundFrame` authority tier exceeded what `caller_principal_form` or its `auth_mechanism` admits.
    InboundTierExceedsCallerPrincipal {
        /// Authority tier requested by `inbound_frame_form`.
        inbound_tier: IpcCallerAuthorityTier,
        /// Maximum authority tier permitted by `caller_principal_form`.
        caller_max_tier: IpcCallerAuthorityTier,
        /// Authentication mechanism bound to `caller_principal_form`.
        auth_mechanism: IpcPrincipalAuthMechanism,
    },
    /// `InboundFrame` authority tier exceeded `plan_params.max_caller_authority_tier()`.
    InboundTierExceedsPlanCeiling {
        /// Authority tier requested by `inbound_frame_form`.
        inbound_tier: IpcCallerAuthorityTier,
        /// Maximum caller authority tier granted to the stage handle.
        plan_max_tier: IpcCallerAuthorityTier,
    },
    /// Zero operations in `plan_params.allowed_operations()` matched the inbound frame's authority tier, local-presence flag, and idempotency-key policy.
    NoPlanOperationMatchesInboundForm {
        /// Inbound frame authority tier.
        authority_tier: IpcCallerAuthorityTier,
        /// Inbound frame idempotency-key mutation requirement flag.
        requires_idempotency_key: bool,
    },
    /// Non-presence call unexpectedly carried a `PresenceNonce` or `PresenceReceipt` form descriptor.
    UnexpectedPresenceSlotForTier {
        /// First unexpected presence slot present (`PresenceNonce` checked ahead of `PresenceReceipt`).
        slot: IpcSlotIdentifier,
        /// Non-presence authority tier declared on `inbound_frame_form`.
        authority_tier: IpcCallerAuthorityTier,
    },
    /// `ControlPrincipalWithLocalPresence` call omitted a required `PresenceNonce` or `PresenceReceipt` form descriptor.
    MissingPresenceSlotForEscalation {
        /// First missing presence slot (`PresenceNonce` checked ahead of `PresenceReceipt`).
        missing_slot: IpcSlotIdentifier,
    },
    /// `PresenceNonce` form descriptor is absent from `declaration.accepted_presence_nonce_forms()`.
    UnacceptedPresenceNonceForm {
        /// Unaccepted presence-nonce form descriptor.
        nonce_form: IpcPresenceNonceFormDescriptor,
    },
    /// `PresenceReceipt` form descriptor is absent from `declaration.accepted_presence_receipt_forms()`.
    UnacceptedPresenceReceiptForm {
        /// Unaccepted presence-receipt form descriptor.
        receipt_form: IpcPresenceReceiptFormDescriptor,
    },
    /// Pending `PresenceNonce` and confirmed `PresenceReceipt` disagreed on their daemon-owned interactive confirmation surface.
    PresenceSurfaceDisagreement {
        /// Confirmation surface declared on `presence_nonce_form`.
        nonce_surface: IpcPresenceConfirmationSurface,
        /// Confirmation surface declared on `presence_receipt_form`.
        receipt_surface: IpcPresenceConfirmationSurface,
    },
    /// Shared presence confirmation surface is absent from `plan_params.required_presence_surfaces()`.
    UnadmittedPresenceSurface {
        /// Unadmitted interactive confirmation surface.
        surface: IpcPresenceConfirmationSurface,
    },
    /// `PresenceNonce` maximum confirmation TTL exceeded `plan_params.presence_ttl_millis()`.
    PresenceNonceTtlExceedsPlanLimit {
        /// Maximum TTL declared on `presence_nonce_form` in milliseconds.
        nonce_max_ttl_millis: u64,
        /// Maximum TTL admitted by `plan_params` in milliseconds.
        plan_ttl_millis: u64,
    },
    /// `PresenceNonce` or `PresenceReceipt` principal form disagreed with `caller_principal_form.principal_form()`.
    PrincipalFormMismatch {
        /// First disagreeing presence slot (`PresenceNonce` checked ahead of `PresenceReceipt`).
        slot: IpcSlotIdentifier,
        /// Expected caller principal form descriptor.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Disagreed principal form descriptor carried by `slot`.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Lowest-ordered `IpcSlotInheritanceRule` in `declaration.output_inheritance_rules()` lay outside closed valid slot-property pairings.
    IncompatibleSlotInheritanceRule {
        /// Lowest-ordered structurally incompatible slot-inheritance rule.
        rule: IpcSlotInheritanceRule,
    },
    /// Zero entries in `declaration.emitted_outbound_frame_forms()` matched the inbound frame's authority tier and idempotency-key policy.
    NoMatchingOutboundFrameForm {
        /// Inbound frame authority tier.
        authority_tier: IpcCallerAuthorityTier,
        /// Inbound frame idempotency-key mutation requirement flag.
        requires_idempotency_key: bool,
    },
    /// Every tier- and idempotency-matching outbound frame candidate exceeded `plan_params.frame_bound()`.
    OutboundFrameExceedsDeclaredCeiling {
        /// Frame bound of the lowest-ordered offending outbound candidate.
        candidate_frame_bound: IpcFrameBoundFormDescriptor,
        /// Stage's admitted pre-parse frame bound ceiling.
        ceiling_frame_bound: IpcFrameBoundFormDescriptor,
    },
    /// Applying the lowest-ordered active `OutboundFrame` inheritance rule eliminated all remaining ceiling-bounded outbound candidates.
    UnsatisfiedSlotInheritanceRule {
        /// Active `OutboundFrame` inheritance rule that left zero candidates.
        rule: IpcSlotInheritanceRule,
    },
    /// More than one distinct `OutboundFrame` form descriptor remained after tier, idempotency, ceiling, and inheritance filtering.
    AmbiguousOutboundFrameForm {
        /// Number of ambiguous remaining outbound frame form candidates (`> 1`).
        candidate_count: usize,
    },
}

/// Direct two-arm acceptance return alias for [`super::accept_ipc_forms`] with zero per-function wrapper struct.
pub type IpcAcceptanceReturn = Result<IpcAcceptedForms, IpcCompositionRefusal>;

/// Named standalone function-pointer signature alias for [`super::accept_ipc_forms`].
pub type AcceptIpcFormsFn =
    fn(&IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload) -> IpcAcceptanceReturn;
