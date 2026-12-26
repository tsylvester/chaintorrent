//! Closed refusal-classification identifier, four-slot acceptance signature types, and [`WalletCompositionRefusal`] definitions for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountId, WalletCallBounds, WalletCrossSlotRelation, WalletIdentifier, WalletInputForms,
    WalletMemberDeclaration, WalletOperationKind, WalletOutputForms, WalletOutputInheritanceRule,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor, WalletStagePlanParams,
};

/// Closed refusal-classification identifier for [`WalletCompositionRefusal`] (`IC-05`, `IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-REFUSAL-KIND-SPELLING-AND-WIRE-CODE, BRANCH-REFUSAL-KIND-ADMIT-KNOWN-NAME, BRANCH-REFUSAL-KIND-REFUSE-UNKNOWN-NAME, BRANCH-REFUSAL-KIND-ADMIT-KNOWN-WIRE-CODE, BRANCH-REFUSAL-KIND-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: WalletAcceptanceRefusalKind::ALL is strictly ascending in Ord and wire_code 1_u8..=14_u8, round-trips names and wire codes, and refuses unknown spellings and reserved wire code 0_u8.
/// // Arrange: all 14 closed WalletAcceptanceRefusalKind variants plus unrecognized name and reserved wire code 0_u8.
/// // Act: inspect ALL order, call try_from_name/try_from_wire_code across every variant, and test unknown boundaries.
/// // Assert: every variant round-trips cleanly in strictly ascending Ord and wire_code 1_u8..=14_u8 order, while unknown name and 0_u8 return typed refusals.
/// use wallet_port::acceptance::{WalletAcceptanceRefusalKind, WalletCompositionRefusal};
///
/// // Arrange
/// let all = WalletAcceptanceRefusalKind::ALL;
///
/// // Act
/// let round_trips: Vec<(u8, Result<WalletAcceptanceRefusalKind, WalletCompositionRefusal>, Result<WalletAcceptanceRefusalKind, WalletCompositionRefusal>)> = all
///     .iter()
///     .copied()
///     .map(|kind| {
///         (
///             kind.wire_code(),
///             WalletAcceptanceRefusalKind::try_from_name(kind.name()),
///             WalletAcceptanceRefusalKind::try_from_wire_code(kind.wire_code()),
///         )
///     })
///     .collect();
/// let unknown_name = WalletAcceptanceRefusalKind::try_from_name("not_a_kind");
/// let reserved_code = WalletAcceptanceRefusalKind::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(all.len(), 14);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// for (idx, ((code, by_name, by_code), kind)) in round_trips.into_iter().zip(all).enumerate() {
///     let expected_code = u8::try_from(idx.saturating_add(1))?;
///     assert_eq!(code, expected_code);
///     assert_eq!(by_name, Ok(kind));
///     assert_eq!(by_code, Ok(kind));
/// }
/// assert_eq!(
///     unknown_name,
///     Err(WalletCompositionRefusal::UnknownRefusalKindName {
///         unrecognized_name: "not_a_kind".to_owned(),
///     })
/// );
/// assert_eq!(
///     reserved_code,
///     Err(WalletCompositionRefusal::UnknownRefusalKindWireCode { wire_code: 0_u8 })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalletAcceptanceRefusalKind {
    /// Boundary identifier spelling or wire-code admission failed (`"unknown_identifier"`, `1_u8`).
    UnknownIdentifier,
    /// Declared execution scope is unsupported by signing-only non-irreversible `wallet-port` (`"execution_scope"`, `2_u8`).
    ExecutionScope,
    /// Target `CAIP-2` namespace or plan session-form member disagrees with the declared wallet member (`"member_namespace"`, `3_u8`).
    MemberNamespace,
    /// Planned or input `WalletOperationKind` is unaccepted or inconsistent (`"operation"`, `4_u8`).
    Operation,
    /// Stage plan exceeds the member's least-authority `WalletAccessScope` (`"access_scope"`, `5_u8`).
    AccessScope,
    /// Stage plan exceeds the member's `WalletCallBounds` ceiling (`"call_bounds"`, `6_u8`).
    CallBounds,
    /// `WalletInputSlot::SessionBinding` form descriptor is unaccepted or mismatched (`"session_slot"`, `7_u8`).
    SessionSlot,
    /// `WalletInputSlot::SigningRequest` form descriptor is missing, unexpected, or mismatched (`"signing_request_slot"`, `8_u8`).
    SigningRequestSlot,
    /// Planned `SignatureSchemeId` is unsupported by the declared wallet member (`"signing_scheme"`, `9_u8`).
    SigningScheme,
    /// `WalletInputSlot::SignerKeyCommitment` form descriptor is unaccepted or disjoint from planned schemes (`"signer_commitment_slot"`, `10_u8`).
    SignerCommitmentSlot,
    /// `WalletInputSlot::PqRotationAnchor` form descriptor fails policy or member acceptance (`"pq_anchor_slot"`, `11_u8`).
    PqAnchorSlot,
    /// `WalletInputSlot::PresenceTicket` violates `IW-07` single-use isolation, policy, or member payload acceptance (`"presence_ticket_slot"`, `12_u8`).
    PresenceTicketSlot,
    /// `WalletInputSlot::SessionAuthToken` violates `IW-07` signing-only secret isolation or transport auth policy (`"secret_isolation"`, `13_u8`).
    SecretIsolation,
    /// Member declaration omits a mandatory cross-slot relation or canonical output inheritance rule (`"declaration_contract"`, `14_u8`).
    DeclarationContract,
}

/// Two-arm boundary admission return type for [`WalletAcceptanceRefusalKind`].
pub type WalletAcceptanceRefusalKindAdmissionReturn =
    Result<WalletAcceptanceRefusalKind, WalletCompositionRefusal>;

/// Fieldless dependency bundle for [`super::accept_wallet_forms`] holding zero port handles because pre-fold and pre-decode form acceptance is deterministic and performs zero process-boundary calls (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsDeps;

/// Static member declaration, stage plan parameters, and declared execution scope evaluated by [`super::accept_wallet_forms`] (`IC-05`, `IW-07`, `BS32`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsParams {
    /// Selected external wallet member's validated [`WalletMemberDeclaration`].
    pub declaration: WalletMemberDeclaration,
    /// Stage's validated [`WalletStagePlanParams`].
    pub plan_params: WalletStagePlanParams,
    /// Declared DAG execution role or `WalletExecutionContext` scope projection.
    pub execution_scope: IdempotencyScopeKind,
}

/// Upstream or received [`WalletInputForms`] bundle evaluated by [`super::accept_wallet_forms`] (`IC-05`, `IW-07`, `BS32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcceptWalletFormsPayload {
    /// Closed per-slot form descriptors projected from upstream declarations or `WalletInput::input_forms`.
    pub input_forms: WalletInputForms,
}

/// Direct two-arm acceptance return alias yielding [`WalletOutputForms`] or [`WalletCompositionRefusal`].
pub type AcceptWalletFormsReturn = Result<WalletOutputForms, WalletCompositionRefusal>;

/// Four-slot standalone acceptance function pointer signature implemented by [`super::accept_wallet_forms`].
pub type AcceptWalletFormsFn = fn(
    &AcceptWalletFormsDeps,
    AcceptWalletFormsParams,
    AcceptWalletFormsPayload,
) -> AcceptWalletFormsReturn;

/// Uniquely owned secret-free thread-safe pre-fold and pre-decode composition refusal for [`super`] (`IC-05`, `IW-07`, `BS32`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-REFUSAL-CLASSIFICATION-AND-SLOT-PROJECTION, BRANCH-REFUSAL-DISPLAY-AND-ERROR-SOURCE
/// // Contract: WalletCompositionRefusal maps every variant to its canonical WalletAcceptanceRefusalKind and Option<WalletInputSlot>, renders secret-free Display text, and returns None from std::error::Error::source.
/// // Arrange: one slot-bound SessionSlotFormMismatch refusal and one non-slot ExecutionScopeUnsupported refusal.
/// // Act: inspect refusal_kind(), refused_input_slot(), Display text, and Error::source() on both refusals.
/// // Assert: slot and kind projections match, Display text uses canonical snake-case names without Debug spellings, and Error::source() is None.
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use wallet_port::acceptance::{WalletAcceptanceRefusalKind, WalletCompositionRefusal};
/// use wallet_port::declaration::{WalletInputSlot, WalletSessionFormDescriptor};
///
/// // Arrange
/// let slot_refusal = WalletCompositionRefusal::SessionSlotFormMismatch {
///     expected_form: WalletSessionFormDescriptor::Eip1193BaseEip712,
///     actual_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
/// };
/// let scope_refusal = WalletCompositionRefusal::ExecutionScopeUnsupported {
///     actual_scope: IdempotencyScopeKind::SagaCompensation,
/// };
///
/// // Act
/// let slot_text = slot_refusal.to_string();
/// let scope_text = scope_refusal.to_string();
///
/// // Assert
/// assert_eq!(slot_refusal.refusal_kind(), WalletAcceptanceRefusalKind::SessionSlot);
/// assert_eq!(slot_refusal.refused_input_slot(), Some(WalletInputSlot::SessionBinding));
/// assert!(slot_text.contains("session_slot"));
/// assert!(slot_text.contains("wallet_session_eip1193_base_eip712"));
/// assert!(slot_text.contains("wallet_session_walletconnect_chainpq_ct_sign_intent"));
/// assert!(!slot_text.contains("Eip1193BaseEip712"));
/// assert!(slot_refusal.source().is_none());
///
/// assert_eq!(scope_refusal.refusal_kind(), WalletAcceptanceRefusalKind::ExecutionScope);
/// assert_eq!(scope_refusal.refused_input_slot(), None);
/// assert!(scope_text.contains("execution_scope"));
/// assert!(scope_text.contains("saga_compensation"));
/// assert!(!scope_text.contains("SagaCompensation"));
/// assert!(scope_refusal.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletCompositionRefusal {
    /// Boundary text spelling matched no [`WalletAcceptanceRefusalKind`] variant.
    UnknownRefusalKindName {
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or outside `1_u8..=14_u8`.
    UnknownRefusalKindWireCode {
        /// Unrecognized or reserved `u8` wire code.
        wire_code: u8,
    },
    /// Execution scope is `SagaRun`, `SagaCompensation`, or `SagaFinalizer`, which signing-only non-irreversible `wallet-port` refuses.
    ExecutionScopeUnsupported {
        /// Unsupported [`IdempotencyScopeKind`] supplied to acceptance.
        actual_scope: IdempotencyScopeKind,
    },
    /// Declared wallet member does not support the planned target `CAIP-2` chain namespace (`BS32`).
    NamespaceUnsupportedByMember {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unsupported target `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
    },
    /// Stage plan's expected session form descriptor belongs to a different wallet member than the declaration.
    PlanSessionFormMemberMismatch {
        /// Declared external wallet member identifier.
        declared_member: WalletIdentifier,
        /// Plan's expected session form descriptor owned by another member.
        plan_session_form: WalletSessionFormDescriptor,
    },
    /// Stage plan requested a [`WalletOperationKind`] absent from the member's `accepted_operations`.
    OperationNotAcceptedByMember {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unaccepted planned wallet operation kind.
        operation: WalletOperationKind,
    },
    /// Input form bundle's `operation` disagrees with `plan_params.operation()`.
    InputOperationMismatch {
        /// Operation declared by `plan_params.operation()`.
        expected_operation: WalletOperationKind,
        /// Operation carried by `payload.input_forms.operation`.
        actual_operation: WalletOperationKind,
    },
    /// Stage plan's `target_chain_id` lies outside the member's least-authority `WalletAccessScope`.
    ChainOutsideMemberScope {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unadmitted target `CAIP-2` chain identifier.
        chain_id: Box<Caip2ChainId>,
    },
    /// Stage plan's `expected_signer_account` lies outside the member's least-authority `WalletAccessScope`.
    AccountOutsideMemberScope {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unadmitted `CAIP-10` signer account identifier.
        account: Box<Caip10AccountId>,
    },
    /// A target contract in `plan_params.allowed_target_contracts()` lies outside member scope or mismatches principal width.
    TargetContractOutsideMemberScope {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unadmitted or width-mismatched target contract principal.
        contract: Box<PrincipalId>,
        /// Principal form required by `plan_params.expected_signing_protocol()`.
        expected_principal_form: PrincipalIdFormDescriptor,
    },
    /// An action in `plan_params.allowed_actions()` lies outside the member's `WalletAccessScope`.
    ActionOutsideMemberScope {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unadmitted intent action kind.
        action_kind: IntentActionKind,
    },
    /// Stage plan's `WalletCallBounds` exceeds the member's declared deadline, RPC response ceiling, or retry ceiling.
    PlanCallBoundsExceedMemberCeiling {
        /// Stage plan's requested process-boundary call bounds.
        plan_bounds: Box<WalletCallBounds>,
        /// Member declaration's upper-bound process-boundary call bounds.
        member_bounds: Box<WalletCallBounds>,
    },
    /// `WalletInputSlot::SessionBinding` form disagrees with `plan_params.expected_session_form()` or member acceptance.
    SessionSlotFormMismatch {
        /// Expected closed session form descriptor from stage plan parameters.
        expected_form: WalletSessionFormDescriptor,
        /// Actual closed session form descriptor carried on `payload.input_forms.session_form`.
        actual_form: WalletSessionFormDescriptor,
    },
    /// `InspectActiveSession` carried an unexpected `WalletInputSlot::SigningRequest` form descriptor.
    UnexpectedSigningRequestSlot {
        /// Unexpected signing-request form descriptor present on `InspectActiveSession`.
        actual_form: WalletSigningRequestFormDescriptor,
    },
    /// `SignExplicitNonceIntent` omitted the required `WalletInputSlot::SigningRequest` form descriptor.
    MissingSigningRequestSlot {
        /// Required signing-request form descriptor expected on `SignExplicitNonceIntent`.
        expected_form: WalletSigningRequestFormDescriptor,
    },
    /// `SignExplicitNonceIntent` carried a `WalletInputSlot::SigningRequest` form incompatible with session, plan, or member.
    SigningRequestSlotFormMismatch {
        /// Expected closed signing-request form descriptor.
        expected_form: WalletSigningRequestFormDescriptor,
        /// Incompatible actual signing-request form descriptor.
        actual_form: WalletSigningRequestFormDescriptor,
    },
    /// Stage plan requested a [`SignatureSchemeId`] absent from the member's `supported_signing_schemes`.
    UnsupportedSigningScheme {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unsupported signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Occupied `WalletInputSlot::SignerKeyCommitment` form is absent from the member's `accepted_signer_commitment_forms`.
    SignerCommitmentFormNotAccepted {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unaccepted handshake key-commitment form descriptor.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Occupied `WalletInputSlot::SignerKeyCommitment` form admits no scheme in `plan_params.allowed_signing_schemes()`.
    SignerCommitmentDisjointFromPlanSchemes {
        /// Disjoint handshake key-commitment form descriptor.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// `WalletInputSlot::PqRotationAnchor` fails `plan_params.pq_anchor_requirement()` (`BS32`).
    PqAnchorPolicyUnsatisfied {
        /// Required post-quantum anchor policy from stage plan parameters.
        required_policy: WalletPqAnchorRequirement,
        /// Actual optional post-quantum anchor form descriptor.
        actual_form: Option<PqKeyCommitmentFormDescriptor>,
    },
    /// Occupied `WalletInputSlot::PqRotationAnchor` form is absent from the member's `accepted_pq_anchor_forms`.
    PqAnchorFormNotAcceptedByMember {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unaccepted post-quantum anchor form descriptor.
        actual_form: PqKeyCommitmentFormDescriptor,
    },
    /// Occupied `WalletInputSlot::PresenceTicket` carries a secret-backed [`SingleUseFormDescriptor`] (`IW-07`).
    SecretSingleUseTicketForbidden {
        /// Forbidden secret-backed single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// `WalletInputSlot::PresenceTicket` fails `plan_params.presence_ticket_policy()` (`IW-07`).
    PresenceTicketPolicyUnsatisfied {
        /// Required presence-ticket policy from stage plan parameters.
        required_policy: WalletPresenceTicketPolicy,
        /// Actual optional single-use form descriptor.
        actual_form: Option<SingleUseFormDescriptor>,
    },
    /// Occupied public `WalletInputSlot::PresenceTicket` payload kind is absent from the member's `accepted_presence_ticket_payload_kinds`.
    PresenceTicketPayloadNotAcceptedByMember {
        /// Declared external wallet member identifier.
        member_id: WalletIdentifier,
        /// Unaccepted single-use payload kind (`Public`).
        payload_kind: SingleUsePayloadKind,
        /// Single-use scope of the presence ticket.
        scope: SingleUseScope,
        /// Public single-use material kind of the presence ticket.
        public_material_kind: Option<PublicSingleUseMaterialKind>,
    },
    /// Occupied `WalletInputSlot::SessionAuthToken` carries custody-protected or non-`VerificationSecret` secret material (`IW-07`).
    ForbiddenSecretMaterialInWalletSlot {
        /// Secret custody class (`CustodyProtected` or `MemoryOnly`).
        custody_class: SecretCustodyClass,
        /// Forbidden secret material kind.
        material_kind: SecretMaterialKind,
        /// Forbidden secret form descriptor.
        actual_form: SecretFormDescriptor,
    },
    /// Occupied `VerificationSecret` `WalletInputSlot::SessionAuthToken` is disallowed by member or plan `WalletSessionAuthPolicy`.
    SessionAuthSecretDisallowedByPolicy {
        /// Member declaration's session authentication secret policy.
        member_policy: WalletSessionAuthPolicy,
        /// Stage plan's session authentication secret policy.
        plan_policy: WalletSessionAuthPolicy,
        /// Disallowed `VerificationSecret` form descriptor.
        actual_form: SecretFormDescriptor,
    },
    /// Member declaration omits a mandatory [`WalletCrossSlotRelation`] governing the stage (`IC-05`, `IW-07`, `BS32`).
    MissingRequiredCrossSlotRelation {
        /// Planned wallet operation kind.
        operation: WalletOperationKind,
        /// Mandatory cross-slot relation omitted from the member declaration.
        missing_relation: WalletCrossSlotRelation,
    },
    /// Member declaration omits a canonical [`WalletOutputInheritanceRule`] for `operation`.
    MissingOutputInheritanceRule {
        /// Planned wallet operation kind.
        operation: WalletOperationKind,
        /// Canonical output-slot inheritance rule omitted from the member declaration.
        missing_rule: WalletOutputInheritanceRule,
    },
}
