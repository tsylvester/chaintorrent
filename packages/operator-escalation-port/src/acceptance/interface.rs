//! Closed fold-policy and topological-ordering identifiers, four-slot standalone acceptance input and output types, secret-free composition refusals, and function aliases for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use crate::declaration::{
    EscalatedDurableJobState, EscalationCrashRepetition, EscalationOutputFieldInheritance,
    EscalationProtocolProfile, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInputSlot, OperatorEscalationMemberDeclaration, OperatorEscalationPlanParams,
    OperatorEscalationReceiptFormDescriptor,
};

/// Closed stage admission policy governing whether crash-repeating escalation members are permitted.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05, BRANCH-POLICY-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: EscalationStageRepetitionPolicy::ALL orders KeyDeduplicatedOnly before CrashRepetitionAdmitted and maps each variant to its canonical snake-case spelling.
/// // Arrange: EscalationStageRepetitionPolicy::ALL.
/// // Act: project canonical spellings via name() and compare adjacent variants under Ord.
/// // Assert: spellings equal ["key_deduplicated_only", "crash_repetition_admitted"] and KeyDeduplicatedOnly < CrashRepetitionAdmitted.
/// use operator_escalation_port::acceptance::EscalationStageRepetitionPolicy;
///
/// // Arrange
/// let all = EscalationStageRepetitionPolicy::ALL;
///
/// // Act
/// let spellings = all.map(EscalationStageRepetitionPolicy::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     ["key_deduplicated_only", "crash_repetition_admitted"]
/// );
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationStageRepetitionPolicy {
    /// Requires key-deduplicated escalation execution (`"key_deduplicated_only"`).
    KeyDeduplicatedOnly,
    /// Admits members whose external escalation delivery may repeat across crash recovery (`"crash_repetition_admitted"`).
    CrashRepetitionAdmitted,
}

/// Closed DAG topological-ordering classification for a `Resumable` escalation stage relative to refusal-capable stages.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05, BRANCH-POLICY-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// // Contract: EscalationFinalityOrderContext::ALL orders StrictlyDownstream before ConcurrentOrLaterRefusalPresent and maps each variant to its canonical snake-case spelling.
/// // Arrange: EscalationFinalityOrderContext::ALL.
/// // Act: project canonical spellings via name() and compare adjacent variants under Ord.
/// // Assert: spellings equal ["strictly_downstream", "concurrent_or_later_refusal_present"] and StrictlyDownstream < ConcurrentOrLaterRefusalPresent.
/// use operator_escalation_port::acceptance::EscalationFinalityOrderContext;
///
/// // Arrange
/// let all = EscalationFinalityOrderContext::ALL;
///
/// // Act
/// let spellings = all.map(EscalationFinalityOrderContext::name);
///
/// // Assert
/// assert_eq!(
///     spellings,
///     ["strictly_downstream", "concurrent_or_later_refusal_present"]
/// );
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationFinalityOrderContext {
    /// Every other stage capable of raising a post-admission refusal stands strictly upstream of this escalation stage (`"strictly_downstream"`).
    StrictlyDownstream,
    /// Another stage capable of raising a post-admission refusal runs concurrently with or downstream of this escalation stage (`"concurrent_or_later_refusal_present"`).
    ConcurrentOrLaterRefusalPresent,
}

/// Stateless collaborator-dependencies slot for [`super::accept_operator_escalation`], carrying zero handles because slot-form and finality acceptance is pure deterministic computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptanceDeps;

/// Member-declaration, stage-plan, expected-finality, DAG-ordering, and crash-repetition parameters for [`super::accept_operator_escalation`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptanceParams {
    /// Validated `Resumable` escalation member declaration.
    pub declaration: OperatorEscalationMemberDeclaration,
    /// Admitted stage plan parameters fixing expected incident kind and protocol profile.
    pub plan_params: OperatorEscalationPlanParams,
    /// Finality mode expected by the enclosing stage wiring.
    pub stage_expected_finality: OperatorEscalationFinalityMode,
    /// DAG topological-ordering context relative to refusal-capable stages.
    pub finality_order_context: EscalationFinalityOrderContext,
    /// Stage admission policy governing crash-repeating escalation members.
    pub repetition_policy: EscalationStageRepetitionPolicy,
}

/// Optional upstream DAG descriptor attachments verified during pre-run DAG folding across diagnostic, secret-free custody, and protocol-anchor slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscalationUpstreamDescriptorBindings {
    /// Optional upstream idempotency-key scope classification.
    pub key_scope_kind: Option<IdempotencyScopeKind>,
    /// Optional upstream durable-job-state classification.
    pub durable_job_state: Option<EscalatedDurableJobState>,
    /// Optional upstream custodied secret form descriptor (`MemoryOnly` refused).
    pub custodied_secret_form: Option<SecretFormDescriptor>,
    /// Optional upstream custodied single-use form descriptor (`MemoryOnly` refused).
    pub custodied_single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional upstream content-commitment Merkle-root form descriptor (`PlaintextAbsent` refused).
    pub content_commitment_root_form: Option<MerkleRootForm>,
    /// Optional upstream `CAIP-2` chain namespace (`BaseEvm` and `ChainPq` profiles only).
    pub caip2_namespace: Option<Caip2ChainNamespace>,
    /// Optional upstream principal-identifier form descriptor (`BaseEvm` and `ChainPq` profiles only).
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional upstream entitlement-identifier form descriptor (`BaseEvm` and `ChainPq` profiles only).
    pub entitlement_form: Option<EntitlementIdFormDescriptor>,
    /// Optional upstream handshake key-commitment form descriptor (`BaseEvm` and `ChainPq` profiles only).
    pub handshake_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional upstream credential-KEM suite form (`BaseEvm` and `ChainPq` profiles only).
    pub credential_form: Option<CredentialForm>,
    /// Optional upstream signed-intent replay-witness form descriptor (`BaseEvm` and `ChainPq` profiles only).
    pub signed_intent_form: Option<SignedIntentFormDescriptor>,
    /// Optional upstream claim-voucher replay-witness form descriptor (`BaseEvm` and `ChainPq` profiles only).
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
}

/// Slot-form acceptance payload pairing the [`OperatorEscalationInputSlot::IncidentAlert`] form descriptor with optional pre-run [`EscalationUpstreamDescriptorBindings`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptancePayload {
    /// Received or declared [`OperatorEscalationInputSlot::IncidentAlert`] form descriptor.
    pub incident_alert_form: OperatorEscalationAlertFormDescriptor,
    /// `None` on pre-decode receipt checks where only the alert form descriptor is present; `Some(...)` on pre-run DAG fold checks.
    pub upstream_descriptors: Option<EscalationUpstreamDescriptorBindings>,
}

/// Computed accepted input and output form descriptors, finality metadata, and output inheritance bindings returned by [`super::accept_operator_escalation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorEscalationAcceptedForms {
    /// Accepted [`OperatorEscalationInputSlot::IncidentAlert`] form descriptor.
    pub accepted_alert_form: OperatorEscalationAlertFormDescriptor,
    /// Computed output acknowledgement-receipt form descriptor.
    pub emitted_receipt_form: OperatorEscalationReceiptFormDescriptor,
    /// Admitted stage finality mode ([`OperatorEscalationFinalityMode::Resumable`]).
    pub finality_mode: OperatorEscalationFinalityMode,
    /// Admitted member crash-repetition classification.
    pub crash_repetition: EscalationCrashRepetition,
    /// Static strictly ascending output-form property inheritance bindings from [`OperatorEscalationInputSlot::IncidentAlert`].
    pub inherited_output_fields: &'static [EscalationOutputFieldInheritance],
}

/// Distinct secret-free pre-run DAG fold and receipt slot-form composition refusal for `operator-escalation-port`.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: OperatorEscalationCompositionRefusal formats deterministic secret-free messages via closed identifier spellings without Debug formatting and returns None from Error::source.
/// // Arrange: OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden for SecretMaterialKind::PieceGroupKey.
/// // Act: render via Display and inspect std::error::Error::source.
/// // Assert: rendered message names "piece_group_key" without Debug variant identifiers and source() is None.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretMaterialKind;
/// use operator_escalation_port::acceptance::OperatorEscalationCompositionRefusal;
///
/// // Arrange
/// let refusal = OperatorEscalationCompositionRefusal::MemoryOnlyCustodySecretForbidden {
///     material_kind: SecretMaterialKind::PieceGroupKey,
/// };
///
/// // Act
/// let message = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(message.contains("piece_group_key"));
/// assert!(!message.contains("PieceGroupKey"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperatorEscalationCompositionRefusal {
    /// Stage wiring expected a finality mode differing from the member declaration's `Resumable` finality mode.
    FinalityModeMismatch {
        /// Finality mode expected by the enclosing stage.
        expected_mode: OperatorEscalationFinalityMode,
        /// Finality mode declared by the member (`Resumable`).
        declared_mode: OperatorEscalationFinalityMode,
    },
    /// Another stage capable of post-admission refusal runs concurrently with or downstream of this `Resumable` stage.
    ResumableOrderingViolation,
    /// Member declares `MayRepeatAfterCrash` while stage admission requires `KeyDeduplicatedOnly`.
    UnadmittedCrashRepetition {
        /// Member identifier declaring crash repetition.
        identifier: OperatorEscalationIdentifier,
    },
    /// Stage `plan_params.expected_alert_form()` is not accepted by the member declaration.
    PlanFormUnsupportedByMember {
        /// Member identifier refusing the plan form.
        identifier: OperatorEscalationIdentifier,
        /// Alert form computed from `plan_params`.
        expected_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Input slot form descriptor is not accepted by the member declaration.
    SlotFormUnsupportedByMember {
        /// Refused input slot (`OperatorEscalationInputSlot::IncidentAlert`).
        slot: OperatorEscalationInputSlot,
        /// Member identifier refusing the input slot form.
        identifier: OperatorEscalationIdentifier,
        /// Received or upstream-emitted alert form descriptor.
        received_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Input slot form descriptor is accepted by the member but disagrees with `plan_params.expected_alert_form()`.
    SlotFormDisagreesWithPlan {
        /// Input slot whose form disagrees with stage plan parameters.
        slot: OperatorEscalationInputSlot,
        /// Alert form expected by `plan_params`.
        expected_form: OperatorEscalationAlertFormDescriptor,
        /// Received or upstream-emitted alert form descriptor.
        received_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Upstream idempotency-key scope is incompatible with the alert form's [`OperatorEscalationIncidentKind`].
    IncompatibleIdempotencyScope {
        /// Alert form's incident classification.
        incident_kind: OperatorEscalationIncidentKind,
        /// Refused upstream idempotency-key scope classification.
        scope_kind: IdempotencyScopeKind,
    },
    /// Upstream durable-job-state identifier is incompatible with the alert form's [`OperatorEscalationIncidentKind`].
    IncompatibleDurableJobState {
        /// Alert form's incident classification.
        incident_kind: OperatorEscalationIncidentKind,
        /// Refused upstream durable job state.
        durable_job_state: EscalatedDurableJobState,
    },
    /// Upstream custody summary references a `SecretCustodyClass::MemoryOnly` secret descriptor (`XA-04`).
    MemoryOnlyCustodySecretForbidden {
        /// Refused memory-only secret material kind.
        material_kind: SecretMaterialKind,
    },
    /// Upstream `CustodyProtected` secret descriptor declares a byte length outside `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH`.
    CustodiedSecretLengthOutOfBounds {
        /// Out-of-bounds declared secret byte length.
        declared_byte_length: usize,
        /// Minimum admitted secret byte length (`1`).
        min_bytes: usize,
        /// Maximum admitted secret byte length (`8_388_608`).
        max_bytes: usize,
    },
    /// Upstream custody summary references a single-use descriptor backed by `SecretCustodyClass::MemoryOnly` material.
    MemoryOnlySingleUseCustodyForbidden {
        /// Refused memory-only single-use form descriptor.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Upstream single-use descriptor declares a byte length outside `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH`.
    CustodiedSingleUseLengthOutOfBounds {
        /// Out-of-bounds declared single-use byte length.
        declared_byte_length: usize,
        /// Minimum admitted single-use byte length (`1`).
        min_bytes: usize,
        /// Maximum admitted single-use byte length (`8_388_608`).
        max_bytes: usize,
    },
    /// Upstream content-commitment descriptor uses `MerkleRootForm::PlaintextAbsent`, which carries no concrete non-zero `MerkleRoot`.
    AbsentPlaintextMerkleRootUnsupported {
        /// Refused absent-plaintext Merkle-root form descriptor.
        root_form: MerkleRootForm,
    },
    /// Upstream protocol-anchor descriptor was supplied on a `HostOnly` alert form.
    ProtocolAnchorForbiddenOnHostProfile {
        /// `HostOnly` alert form refusing protocol-anchor descriptors.
        alert_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Upstream `CAIP-2` chain namespace disagrees with the alert form's [`EscalationProtocolProfile`].
    ChainNamespaceProfileMismatch {
        /// Active protocol profile (`BaseEvm` or `ChainPq`).
        profile: EscalationProtocolProfile,
        /// Expected `CAIP-2` namespace for `profile`.
        expected_namespace: Caip2ChainNamespace,
        /// Refused upstream `CAIP-2` namespace.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Upstream principal-identifier form disagrees with the alert form's [`EscalationProtocolProfile`].
    PrincipalFormProfileMismatch {
        /// Active protocol profile (`BaseEvm` or `ChainPq`).
        profile: EscalationProtocolProfile,
        /// Expected principal form descriptor for `profile`.
        expected_form: PrincipalIdFormDescriptor,
        /// Refused upstream principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Upstream entitlement-identifier form disagrees with the alert form's [`EscalationProtocolProfile`].
    EntitlementFormProfileMismatch {
        /// Active protocol profile (`BaseEvm` or `ChainPq`).
        profile: EscalationProtocolProfile,
        /// Expected entitlement form descriptor for `profile`.
        expected_form: EntitlementIdFormDescriptor,
        /// Refused upstream entitlement form descriptor.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// Upstream descriptors simultaneously attach both a signed-intent and a claim-voucher replay witness.
    ConflictingReplayWitnessForms {
        /// Attached signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
        /// Simultaneously attached claim-voucher form descriptor.
        voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Upstream signed-intent form's `CAIP-2` namespace disagrees with the alert form's [`EscalationProtocolProfile`].
    SignedIntentFormProfileMismatch {
        /// Active protocol profile (`BaseEvm` or `ChainPq`).
        profile: EscalationProtocolProfile,
        /// Expected `CAIP-2` namespace for `profile`.
        expected_namespace: Caip2ChainNamespace,
        /// Refused signed-intent form descriptor.
        intent_form: SignedIntentFormDescriptor,
    },
    /// Upstream claim-voucher form's principal form disagrees with the alert form's [`EscalationProtocolProfile`].
    ClaimVoucherFormProfileMismatch {
        /// Active protocol profile (`BaseEvm` or `ChainPq`).
        profile: EscalationProtocolProfile,
        /// Expected principal form descriptor for `profile`.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Refused claim-voucher form descriptor.
        voucher_form: ClaimVoucherFormDescriptor,
    },
}

/// Direct two-arm acceptance return alias with zero per-function return wrapper struct.
pub type OperatorEscalationAcceptanceReturn =
    Result<OperatorEscalationAcceptedForms, OperatorEscalationCompositionRefusal>;

pub(super) type InternalAcceptanceCheckReturn = Result<(), OperatorEscalationCompositionRefusal>;

/// Four-slot standalone acceptance function type implemented by [`super::accept_operator_escalation`].
pub type OperatorEscalationAcceptanceFn = fn(
    &OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceParams,
    OperatorEscalationAcceptancePayload,
) -> OperatorEscalationAcceptanceReturn;
