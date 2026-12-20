//! Public acceptance dependency, parameter, and payload structs, direct return and function-pointer aliases, computed [`LifecycleAcceptedForms`], and pre-run [`LifecycleCompositionRefusal`] surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor,
    LifecycleCrashRepetitionBehavior, LifecycleFinalityDeclaration, LifecycleFinalityMode,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleInheritedFieldBinding,
    LifecycleInputFormBundle, LifecycleLockScope, LifecycleMemberDeclaration,
    LifecycleOperationKind, LifecycleOutcomeFormDescriptor, LifecyclePrivilegeScope,
    LifecycleRefusalPosture, LifecycleSlotRelation, LifecycleStagePlanParams, LifecycleTargetKind,
};

/// Fieldless dependency struct supplying the `deps` slot for pure deterministic [`super::accept_lifecycle`] evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAcceptanceDeps;

/// Selected OS lifecycle member declaration and validated stage plan parameters evaluated by [`super::accept_lifecycle`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAcceptanceParams {
    /// Selected OS lifecycle adapter's static capability and finality declaration.
    pub declaration: LifecycleMemberDeclaration,
    /// Stage plan parameters governing operation, scopes, protocol descriptors, finality, and crash repetition.
    pub plan_params: LifecycleStagePlanParams,
}

/// Per-slot input form bundle and optional received single-use form descriptor evaluated ahead of receipt decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAcceptancePayload {
    /// Per-slot command and authorization form descriptors for the stage or received family call.
    pub input_forms: LifecycleInputFormBundle,
    /// Optional single-use form descriptor (`None` when the authorization slot is `Absent`, or borrowed via [`crate::declaration::SingleUseLifecycleAuthorizationProduct::single_use_form_descriptor`] without consuming the wrapper).
    pub received_single_use_form: Option<SingleUseFormDescriptor>,
}

/// Direct two-arm return alias for [`super::accept_lifecycle`] with zero per-function return wrappers.
pub type LifecycleAcceptanceReturn = Result<LifecycleAcceptedForms, LifecycleCompositionRefusal>;

/// Function-pointer alias for [`super::accept_lifecycle`].
pub type LifecycleAcceptanceFn = fn(
    &LifecycleAcceptanceDeps,
    LifecycleAcceptanceParams,
    LifecycleAcceptancePayload,
) -> LifecycleAcceptanceReturn;

/// Computed output form and stage-execution contract record emitted by [`super::accept_lifecycle`] upon admission.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAcceptedForms {
    /// Admitted OS lifecycle member identifier.
    pub member: LifecycleIdentifier,
    /// Admitted lifecycle operation kind.
    pub operation: LifecycleOperationKind,
    /// Resource target kind (`SingleInstanceLock` or `DaemonService`).
    pub target_kind: LifecycleTargetKind,
    /// Admitted target OS host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Admitted privilege scope (`SI-06`).
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Admitted single-instance lock scope (`IC-03`).
    pub lock_scope: LifecycleLockScope,
    /// Admitted holder principal identifier width form.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Compatibility suite form (`None` on `SingleInstanceLock`, `Some` on `DaemonService`).
    pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Daemon binary commitment codec (`None` on `SingleInstanceLock`, `Some` on `DaemonService`).
    pub binary_root_codec: Option<MerkleCodecKind>,
    /// Daemon binary commitment root form (`None` on `SingleInstanceLock`, `Some(PlaintextPublic)` on `DaemonService`).
    pub binary_root_form: Option<MerkleRootForm>,
    /// Accepted command slot form descriptor.
    pub accepted_command_form: LifecycleCommandFormDescriptor,
    /// Accepted authorization slot form descriptor.
    pub accepted_authorization_slot: LifecycleAuthorizationSlotForm,
    /// Accepted single-use wrapper form descriptor (`None` when `Absent`, `Some` when `Required`).
    pub accepted_single_use_form: Option<SingleUseFormDescriptor>,
    /// Single-use commit mode (`None` when `Absent`, `Some(DurableStoreCustody)` when `Required`).
    pub single_use_commit_mode: Option<SingleUseCommitMode>,
    /// Secret custody classification of the accepted single-use wrapper (`None` for non-secret public single-use material or `Absent` slot).
    pub single_use_secret_custody_class: Option<SecretCustodyClass>,
    /// Enforced cross-slot relation (`None` when `Absent`, `Some(MatchingPrincipalUnitAndFencingFloor)` when `Required`).
    pub enforced_slot_relation: Option<LifecycleSlotRelation>,
    /// Stage finality declaration (`None` on read-only `Inspection`, `Some` on `PrimaryMutation` and `SagaCompletion`).
    pub stage_finality: Option<LifecycleFinalityDeclaration>,
    /// Whether the stage requires both compensation and finalizer legs wired in the saga plan (`IC-05`).
    pub requires_compensation_and_finalizer: bool,
    /// Resolved crash-repetition behavior for the admitted operation.
    pub crash_repetition_behavior: LifecycleCrashRepetitionBehavior,
    /// Admitted non-`SagaRun` idempotency execution scopes for this stage.
    pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Durable settled output-slot custody mode (`None` on `Inspection`, `Some(PublicMultiUse)` on irreversible mutations).
    pub settled_output_slot_custody: Option<OutputSlotCustodyMode>,
    /// Computed emitted outcome form descriptor.
    pub computed_outcome_form: LifecycleOutcomeFormDescriptor,
    /// Static slice of outcome fields inherited from [`crate::declaration::LifecycleInputSlot::Command`].
    pub inherited_output_fields: &'static [LifecycleInheritedFieldBinding],
}

/// Distinct pre-run and receipt-form composition refusal carrying canonical closed descriptors and slot attribution with zero raw secret bytes.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-06, IC-03, BRANCH-REFUSAL-SLOT-COMMAND, BRANCH-REFUSAL-SLOT-AUTHORIZATION, BRANCH-REFUSAL-SLOT-DECLARATION-OR-PLAN, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: LifecycleCompositionRefusal::refused_input_slot maps command and authorization refusals to their LifecycleInputSlot and declaration/plan refusals to None while Display stays secret-free and Error::source returns None.
/// // Arrange: one HostPlatformMismatch refusal, one UnacceptedCommandForm refusal, and one MemoryOnlySingleUseCustodyRefused refusal.
/// // Act: query refused_input_slot(), Error::source(), and Display formatting across all three refusals.
/// // Assert: slot attributions yield None, Some(Command), and Some(Authorization), Error::source returns None, and Display strings cite canonical identifier names.
/// use std::error::Error;
///
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use lifecycle_port::acceptance::LifecycleCompositionRefusal;
/// use lifecycle_port::declaration::{
///     LifecycleCommandFormDescriptor, LifecycleHostPlatform, LifecycleIdentifier,
///     LifecycleInputSlot, LifecycleLockScope, LifecyclePrivilegeScope,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let platform_refusal = LifecycleCompositionRefusal::HostPlatformMismatch {
///     member: LifecycleIdentifier::Systemd,
///     declared_platform: LifecycleHostPlatform::Linux,
///     requested_platform: LifecycleHostPlatform::MacOs,
/// };
/// let command_refusal = LifecycleCompositionRefusal::UnacceptedCommandForm {
///     member: LifecycleIdentifier::Systemd,
///     actual_form: LifecycleCommandFormDescriptor::SingleInstanceLock {
///         host_platform: LifecycleHostPlatform::MacOs,
///         privilege_scope: LifecyclePrivilegeScope::UserPersistent,
///         lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
///         principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///     },
/// };
/// let custody_refusal = LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused {
///     custody_class: SecretCustodyClass::MemoryOnly,
///     actual_single_use_form: SingleUseFormDescriptor::Unscoped {
///         secret_form: SecretFormDescriptor::PieceGroupKey {
///             declared_byte_length: 32,
///         },
///     },
/// };
///
/// // Act
/// let slots = (
///     platform_refusal.refused_input_slot(),
///     command_refusal.refused_input_slot(),
///     custody_refusal.refused_input_slot(),
/// );
/// let sources = (
///     platform_refusal.source().is_none(),
///     command_refusal.source().is_none(),
///     custody_refusal.source().is_none(),
/// );
/// let rendered = (
///     platform_refusal.to_string(),
///     command_refusal.to_string(),
///     custody_refusal.to_string(),
/// );
///
/// // Assert
/// assert_eq!(
///     slots,
///     (
///         None,
///         Some(LifecycleInputSlot::Command),
///         Some(LifecycleInputSlot::Authorization),
///     )
/// );
/// assert_eq!(sources, (true, true, true));
/// assert!(rendered.0.contains("systemd") && rendered.0.contains("linux") && rendered.0.contains("macos"));
/// assert!(rendered.1.contains("single_instance_lock"));
/// assert!(rendered.2.contains("memory_only") && rendered.2.contains("piece_group_key"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleCompositionRefusal {
    /// Stage plan host platform disagreed with the member declaration's host platform.
    HostPlatformMismatch {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Host platform declared by the member.
        declared_platform: LifecycleHostPlatform,
        /// Conflicting host platform requested by the stage plan.
        requested_platform: LifecycleHostPlatform,
    },
    /// Stage plan requested a privilege scope absent from the member's `accepted_privilege_scopes` (`SI-06`).
    UnacceptedPrivilegeScope {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unadmitted privilege scope requested by the stage plan.
        requested_scope: LifecyclePrivilegeScope,
    },
    /// Stage plan requested a lock scope absent from the member's `accepted_lock_scopes` (`IC-03`).
    UnacceptedLockScope {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unadmitted single-instance lock scope requested by the stage plan.
        requested_scope: LifecycleLockScope,
    },
    /// Stage plan requested a principal identifier width absent from the member's `accepted_principal_id_forms`.
    UnacceptedPrincipalIdForm {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unadmitted principal identifier form descriptor requested by the stage plan.
        requested_form: PrincipalIdFormDescriptor,
    },
    /// Stage plan requested a daemon binary commitment codec absent from the member's `accepted_binary_root_codecs`.
    UnacceptedBinaryRootCodec {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unadmitted Merkle wire codec requested by the stage plan.
        requested_codec: MerkleCodecKind,
    },
    /// Stage plan requested an operation absent from the member's `accepted_operations`.
    UnacceptedOperation {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Unadmitted lifecycle operation requested by the stage plan.
        requested_operation: LifecycleOperationKind,
    },
    /// Primary mutation stage requested a finality mode absent from the member's `accepted_finality_modes`.
    UnacceptedFinalityMode {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Primary mutation operation requested by the stage plan.
        operation: LifecycleOperationKind,
        /// Unadmitted finality mode requested by the stage plan.
        requested_finality: LifecycleFinalityMode,
    },
    /// Primary mutation requested `Resumable` finality on a member whose refusal may follow its own irreversible effect (`IC-05`).
    PostEffectRefusalRequiresCompensableFinality {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Primary mutation operation requested by the stage plan.
        operation: LifecycleOperationKind,
        /// Member refusal posture requiring `Compensable` finality.
        refusal_posture: LifecycleRefusalPosture,
    },
    /// Stage plan disallowed crash repetition for an operation the member declares as `MayRepeatAfterCrash` (`IC-05`, `IC-03`).
    UnadmittedCrashRepetition {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Operation whose declared crash repetition is unadmitted by the stage plan.
        operation: LifecycleOperationKind,
        /// Member's declared crash-repetition behavior for the operation.
        declared_behavior: LifecycleCrashRepetitionBehavior,
    },
    /// Stage plan paired `LockLeaseRelease` authorization with an operation other than `ReleaseLock`.
    IncompatibleAuthorizationKindForOperation {
        /// Operation incompatible with the requested authorization kind.
        operation: LifecycleOperationKind,
        /// Incompatible single-use authorization kind.
        authorization_kind: LifecycleAuthorizationKind,
    },
    /// Two-slot `(Command, Authorization)` stage plan omitted the mandatory cross-slot relation.
    MissingRequiredSlotRelation {
        /// Mandatory cross-slot relation omitted from the stage plan.
        expected_relation: LifecycleSlotRelation,
    },
    /// Received command slot descriptor was absent from the member's `accepted_command_forms`.
    UnacceptedCommandForm {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Received command form descriptor outside the member's admitted set.
        actual_form: LifecycleCommandFormDescriptor,
    },
    /// Received command slot descriptor disagreed with the stage plan's `expected_command_form()`.
    CommandSlotFormMismatch {
        /// Expected command form descriptor computed from the stage plan.
        expected_form: LifecycleCommandFormDescriptor,
        /// Disagreeing command form descriptor presented in the payload.
        actual_form: LifecycleCommandFormDescriptor,
    },
    /// Received authorization slot descriptor was absent from the member's `accepted_authorization_slots`.
    UnacceptedAuthorizationSlotForm {
        /// Selected OS lifecycle member identifier.
        member: LifecycleIdentifier,
        /// Received authorization slot descriptor outside the member's admitted set.
        actual_slot: LifecycleAuthorizationSlotForm,
    },
    /// Received authorization slot descriptor disagreed with the stage plan's `authorization_slot()`.
    AuthorizationSlotFormMismatch {
        /// Expected authorization slot descriptor declared on the stage plan.
        expected_slot: LifecycleAuthorizationSlotForm,
        /// Disagreeing authorization slot descriptor presented in the payload.
        actual_slot: LifecycleAuthorizationSlotForm,
    },
    /// Stage with an `Absent` authorization slot received an extraneous `SingleUseFormDescriptor`.
    UnexpectedSingleUseWrapperForm {
        /// Extraneous single-use wrapper form descriptor presented alongside an `Absent` slot.
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// Required authorization slot received a `SecretCustodyClass::MemoryOnly` single-use wrapper refused ahead of durable custody.
    MemoryOnlySingleUseCustodyRefused {
        /// Disallowed secret custody classification (`SecretCustodyClass::MemoryOnly`).
        custody_class: SecretCustodyClass,
        /// Offending memory-only single-use wrapper form descriptor.
        actual_single_use_form: SingleUseFormDescriptor,
    },
    /// Required authorization slot received an absent or mismatched `SingleUseFormDescriptor`.
    SingleUseAuthorizationWrapperFormMismatch {
        /// Expected single-use wrapper form descriptor projected from the authorization slot descriptor.
        expected_single_use_form: SingleUseFormDescriptor,
        /// Actual optional single-use wrapper form descriptor presented in the payload.
        actual_single_use_form: Option<SingleUseFormDescriptor>,
    },
}
