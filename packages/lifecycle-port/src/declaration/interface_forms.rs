//! Closed bounded form descriptors, validated unit name, finality declaration, stage plan parameters, and member declaration types for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleLockScope, LifecycleLockScopeAdmission,
    LifecycleMemberFinalityProfile, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission,
    LifecycleRefusalPosture, LifecycleSagaCompletionOperation, LifecycleSlotRelation,
};
use super::interface_error::LifecycleDeclarationError;

/// Closed bounded form descriptor governing [`super::LifecycleCommandProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleCommandFormDescriptor {
    /// Single-instance lock command form (`107` or `151` versioned bytes).
    SingleInstanceLock {
        /// Target OS host platform.
        host_platform: LifecycleHostPlatform,
        /// Privilege scope governing lock custody.
        privilege_scope: LifecyclePrivilegeScope,
        /// Single-instance lock contention scope.
        lock_scope: LifecycleLockScope,
        /// Principal identifier width form (`EvmBytes20` or `ProtocolBytes64`).
        principal_id_form: PrincipalIdFormDescriptor,
    },
    /// Managed daemon service command form (`239` or `283` versioned bytes).
    DaemonService {
        /// Target OS host platform.
        host_platform: LifecycleHostPlatform,
        /// Privilege scope governing service registration.
        privilege_scope: LifecyclePrivilegeScope,
        /// Companion lock contention scope.
        lock_scope: LifecycleLockScope,
        /// Principal identifier width form (`EvmBytes20` or `ProtocolBytes64`).
        principal_id_form: PrincipalIdFormDescriptor,
        /// Compatibility suite identifier form descriptor.
        suite_id_form: CompatibilitySuiteIdFormDescriptor,
        /// Wire codec of the universal `PlaintextPublic` daemon binary Merkle commitment.
        binary_root_codec: MerkleCodecKind,
    },
}

/// Closed bounded form descriptor governing [`super::SingleUseLifecycleAuthorizationProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleAuthorizationFormDescriptor {
    /// Closed single-use authorization kind.
    pub authorization_kind: LifecycleAuthorizationKind,
    /// Privilege scope bound by the authorization.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Lock scope bound by the authorization.
    pub lock_scope: LifecycleLockScope,
    /// Principal identifier width form (`EvmBytes20` or `ProtocolBytes64`).
    pub principal_id_form: PrincipalIdFormDescriptor,
}

/// Closed optional authorization slot descriptor pairing with a command form in [`LifecycleInputFormBundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleAuthorizationSlotForm {
    /// No single-use authorization accompanies the command.
    Absent,
    /// A single-use authorization conforming to the inner descriptor is required.
    Required(LifecycleAuthorizationFormDescriptor),
}

/// Per-slot input form bundle carried by stage plans and [`super::LifecycleFamilyInput::input_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleInputFormBundle {
    /// Closed command form descriptor for [`super::LifecycleInputSlot::Command`].
    pub command_form: LifecycleCommandFormDescriptor,
    /// Closed authorization slot descriptor for [`super::LifecycleInputSlot::Authorization`].
    pub authorization_slot: LifecycleAuthorizationSlotForm,
}

/// Closed bounded form descriptor governing [`super::LifecycleOutcomeProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleOutcomeFormDescriptor {
    /// Single-instance lock outcome form (`109` or `153` versioned bytes).
    LockOutcome {
        /// Target OS host platform inherited from command slot.
        host_platform: LifecycleHostPlatform,
        /// Privilege scope inherited from command slot.
        privilege_scope: LifecyclePrivilegeScope,
        /// Lock scope inherited from command slot.
        lock_scope: LifecycleLockScope,
        /// Principal identifier form inherited from command slot.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Whether the outcome reflects a provisional (`Compensable`) mutation.
        provisional: bool,
    },
    /// Managed daemon service outcome form (`241` or `285` versioned bytes).
    ServiceOutcome {
        /// Target OS host platform inherited from command slot.
        host_platform: LifecycleHostPlatform,
        /// Privilege scope inherited from command slot.
        privilege_scope: LifecyclePrivilegeScope,
        /// Lock scope inherited from command slot.
        lock_scope: LifecycleLockScope,
        /// Principal identifier form inherited from command slot.
        principal_id_form: PrincipalIdFormDescriptor,
        /// Compatibility suite form inherited from command slot.
        suite_id_form: CompatibilitySuiteIdFormDescriptor,
        /// Binary Merkle commitment codec inherited from command slot.
        binary_root_codec: MerkleCodecKind,
        /// Whether the outcome reflects a provisional (`Compensable`) mutation.
        provisional: bool,
    },
}

/// Constructor parameters for [`LifecycleUnitName::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifecycleUnitNameConstructorParams {
    /// Candidate canonical OS unit or lock identifier (`1..=64` bytes, `[a-z0-9][a-z0-9._-]*`, no `".."`).
    pub name: String,
}

/// Two-arm constructor return type for [`LifecycleUnitName::try_new`].
pub type LifecycleUnitNameTryNewReturn = Result<LifecycleUnitName, LifecycleDeclarationError>;

/// Validated canonical OS unit or single-instance lock identifier bounded to `1..=64` ASCII bytes.
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, BRANCH-UNIT-NAME-VALID-AND-PROJECTIONS, BRANCH-UNIT-NAME-INVALID
/// // Contract: LifecycleUnitName admits canonical ASCII unit names in 1..=64 bytes and refuses traversal sequences.
/// // Arrange: valid "chaintorrent.daemon-v1" and invalid "bad..unit".
/// // Act: call LifecycleUnitName::try_new on both candidates.
/// // Assert: valid candidate projects identically via as_str/Display and traversal candidate fails with InvalidUnitName.
/// use lifecycle_port::declaration::{
///     LifecycleDeclarationError, LifecycleUnitName, LifecycleUnitNameConstructorParams,
/// };
///
/// // Arrange & Act
/// let valid = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "chaintorrent.daemon-v1".to_owned(),
/// })?;
/// let rejected = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
///     name: "bad..unit".to_owned(),
/// });
///
/// // Assert
/// assert_eq!(valid.as_str(), "chaintorrent.daemon-v1");
/// assert_eq!(valid.to_string(), "chaintorrent.daemon-v1");
/// assert_eq!(
///     rejected,
///     Err(LifecycleDeclarationError::InvalidUnitName { byte_length: 9 })
/// );
/// # Ok::<(), LifecycleDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleUnitName {
    pub(super) name: String,
}

/// Infallible verified constructor parameters for [`LifecycleFinalityDeclaration::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleFinalityVerifiedParams {
    /// Closed invariant-preserving finality specification.
    pub spec: LifecycleFinalitySpec,
}

/// Unvalidated boundary constructor parameters for [`LifecycleFinalityDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleFinalityBoundaryParams {
    /// Declared finality mode (`Compensable` or `Resumable`).
    pub finality_mode: LifecycleFinalityMode,
    /// Declared post-admission refusal posture.
    pub refusal_posture: LifecycleRefusalPosture,
    /// Default crash-repetition behavior for mutating operations.
    pub default_crash_repetition: LifecycleCrashRepetitionBehavior,
    /// Whether refusals may occur after initial admission.
    pub can_refuse_after_admission: bool,
}

/// Two-arm boundary constructor return type for [`LifecycleFinalityDeclaration::try_new`].
pub type LifecycleFinalityDeclarationTryNewReturn =
    Result<LifecycleFinalityDeclaration, LifecycleDeclarationError>;

/// Validated finality, refusal-posture, and crash-repetition declaration for a lifecycle member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleFinalityDeclaration {
    pub(super) finality_mode: LifecycleFinalityMode,
    pub(super) refusal_posture: LifecycleRefusalPosture,
    pub(super) default_crash_repetition: LifecycleCrashRepetitionBehavior,
    pub(super) can_refuse_after_admission: bool,
}

/// Closed authorization-slot specification used inside [`LifecycleStageEffectSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleStageAuthorizationSpec {
    /// Stage accepts no single-use authorization input.
    Absent,
    /// Stage requires a single-use authorization of `authorization_kind` with optional cross-slot relation.
    Required {
        /// Required single-use authorization kind.
        authorization_kind: LifecycleAuthorizationKind,
        /// Optional cross-slot relation constraining command and authorization slots.
        slot_relation: Option<LifecycleSlotRelation>,
    },
}

/// Closed invariant-preserving stage effect specification used by [`LifecycleStagePlanParams::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LifecycleStageEffectSpec {
    /// Read-only lock or service inspection (no finality mode, no authorization slot, no crash repetition).
    Inspection {
        /// Narrowed read-only inspection operation.
        operation: LifecycleInspectionOperation,
    },
    /// Provisional mutating stage wired with finalizer and compensation (`Compensable`).
    CompensableMutation {
        /// Narrowed primary mutating operation.
        operation: LifecyclePrimaryMutationOperation,
        /// Optional single-use authorization requirement.
        authorization: LifecycleStageAuthorizationSpec,
        /// Whether crash repetition is admitted for this stage.
        crash_repetition_admitted: bool,
    },
    /// Idempotent retriable mutating stage (`Resumable`).
    ResumableMutation {
        /// Narrowed primary mutating operation.
        operation: LifecyclePrimaryMutationOperation,
        /// Optional single-use authorization requirement.
        authorization: LifecycleStageAuthorizationSpec,
        /// Whether crash repetition is admitted for this stage.
        crash_repetition_admitted: bool,
    },
    /// Saga finalizer or compensation completion stage (always `Resumable`).
    SagaCompletion {
        /// Narrowed saga completion operation (`FinalizeService` or `CompensateService`).
        operation: LifecycleSagaCompletionOperation,
        /// Optional single-use authorization requirement.
        authorization: LifecycleStageAuthorizationSpec,
        /// Whether crash repetition is admitted for this stage.
        crash_repetition_admitted: bool,
    },
}

/// Infallible verified constructor parameters for [`LifecycleStagePlanParams::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleStagePlanVerifiedParams {
    /// Closed invariant-preserving stage effect specification.
    pub effect_spec: LifecycleStageEffectSpec,
    /// Target host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Target privilege scope.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Target lock scope.
    pub lock_scope: LifecycleLockScope,
    /// Principal identifier width form.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Compatibility suite identifier form.
    pub suite_id_form: CompatibilitySuiteIdFormDescriptor,
    /// Wire codec for universal `PlaintextPublic` daemon binary commitments.
    pub binary_root_codec: MerkleCodecKind,
}

/// Unvalidated boundary constructor parameters for [`LifecycleStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleStagePlanBoundaryParams {
    /// Target lifecycle operation kind.
    pub operation: LifecycleOperationKind,
    /// Target host platform.
    pub host_platform: LifecycleHostPlatform,
    /// Target privilege scope.
    pub privilege_scope: LifecyclePrivilegeScope,
    /// Target lock scope.
    pub lock_scope: LifecycleLockScope,
    /// Principal identifier width form.
    pub principal_id_form: PrincipalIdFormDescriptor,
    /// Compatibility suite identifier form.
    pub suite_id_form: CompatibilitySuiteIdFormDescriptor,
    /// Candidate daemon binary Merkle root form (must be `MerkleRootForm::PlaintextPublic`).
    pub binary_root_form: MerkleRootForm,
    /// Authorization slot requirement for this stage.
    pub authorization_slot: LifecycleAuthorizationSlotForm,
    /// Optional cross-slot relation between command and authorization inputs.
    pub slot_relation: Option<LifecycleSlotRelation>,
    /// Finality mode (`None` on inspection, `Some(Resumable)` on saga completion, `Some(_)` on primary mutation).
    pub finality_mode: Option<LifecycleFinalityMode>,
    /// Whether crash repetition is admitted for a mutating stage.
    pub crash_repetition_admitted: bool,
}

/// Two-arm boundary constructor return type for [`LifecycleStagePlanParams::try_new`].
pub type LifecycleStagePlanParamsTryNewReturn =
    Result<LifecycleStagePlanParams, LifecycleDeclarationError>;

/// Validated stage plan parameters from which expected input and outcome forms are deterministically computable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleStagePlanParams {
    pub(super) operation: LifecycleOperationKind,
    pub(super) host_platform: LifecycleHostPlatform,
    pub(super) privilege_scope: LifecyclePrivilegeScope,
    pub(super) lock_scope: LifecycleLockScope,
    pub(super) principal_id_form: PrincipalIdFormDescriptor,
    pub(super) suite_id_form: CompatibilitySuiteIdFormDescriptor,
    pub(super) binary_root_codec: MerkleCodecKind,
    pub(super) authorization_slot: LifecycleAuthorizationSlotForm,
    pub(super) slot_relation: Option<LifecycleSlotRelation>,
    pub(super) finality_mode: Option<LifecycleFinalityMode>,
    pub(super) crash_repetition_admitted: bool,
}

/// Infallible verified constructor parameters for [`LifecycleMemberDeclaration::new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleMemberDeclarationParams {
    /// Closed lifecycle member identifier.
    pub identifier: LifecycleIdentifier,
    /// Target OS host platform served by this member.
    pub host_platform: LifecycleHostPlatform,
    /// Closed non-empty privilege-scope admission subset.
    pub privilege_admission: LifecyclePrivilegeScopeAdmission,
    /// Closed non-empty lock-scope admission subset.
    pub lock_admission: LifecycleLockScopeAdmission,
    /// Closed non-empty principal-width admission subset.
    pub principal_admission: LifecyclePrincipalWidthAdmission,
    /// Closed invariant-preserving finality profile.
    pub finality_profile: LifecycleMemberFinalityProfile,
    /// Primary mutating operations that may repeat after an unacknowledged crash.
    pub crash_repeating_primary_mutations: BTreeSet<LifecyclePrimaryMutationOperation>,
}

/// Unvalidated boundary constructor parameters for [`LifecycleMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleMemberDeclarationBoundaryParams {
    /// Closed lifecycle member identifier.
    pub identifier: LifecycleIdentifier,
    /// Target OS host platform served by this member.
    pub host_platform: LifecycleHostPlatform,
    /// Non-empty set of admitted privilege scopes.
    pub accepted_privilege_scopes: BTreeSet<LifecyclePrivilegeScope>,
    /// Non-empty set of admitted lock scopes.
    pub accepted_lock_scopes: BTreeSet<LifecycleLockScope>,
    /// Non-empty set of admitted principal identifier forms.
    pub accepted_principal_id_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty set of admitted compatibility suite forms.
    pub accepted_suite_id_forms: BTreeSet<CompatibilitySuiteIdFormDescriptor>,
    /// Non-empty set of admitted daemon binary root codecs.
    pub accepted_binary_root_codecs: BTreeSet<MerkleCodecKind>,
    /// Non-empty set of admitted lifecycle operations.
    pub accepted_operations: BTreeSet<LifecycleOperationKind>,
    /// Non-empty set of admitted command form descriptors.
    pub accepted_command_forms: BTreeSet<LifecycleCommandFormDescriptor>,
    /// Non-empty set of admitted authorization slot forms.
    pub accepted_authorization_slots: BTreeSet<LifecycleAuthorizationSlotForm>,
    /// Non-empty set of emitted outcome form descriptors.
    pub emitted_outcome_forms: BTreeSet<LifecycleOutcomeFormDescriptor>,
    /// Non-empty set of admitted finality modes.
    pub accepted_finality_modes: BTreeSet<LifecycleFinalityMode>,
    /// Primary member finality declaration.
    pub finality_declaration: LifecycleFinalityDeclaration,
    /// Subset of admitted mutating operations that may repeat after a crash.
    pub crash_repeating_operations: BTreeSet<LifecycleOperationKind>,
}

/// Two-arm boundary constructor return type for [`LifecycleMemberDeclaration::try_new`].
pub type LifecycleMemberDeclarationTryNewReturn =
    Result<LifecycleMemberDeclaration, LifecycleDeclarationError>;

/// Validated capability and finality declaration published by each OS lifecycle adapter member.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LifecycleMemberDeclaration {
    pub(super) identifier: LifecycleIdentifier,
    pub(super) host_platform: LifecycleHostPlatform,
    pub(super) accepted_privilege_scopes: BTreeSet<LifecyclePrivilegeScope>,
    pub(super) accepted_lock_scopes: BTreeSet<LifecycleLockScope>,
    pub(super) accepted_principal_id_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) accepted_suite_id_forms: BTreeSet<CompatibilitySuiteIdFormDescriptor>,
    pub(super) accepted_binary_root_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_operations: BTreeSet<LifecycleOperationKind>,
    pub(super) accepted_command_forms: BTreeSet<LifecycleCommandFormDescriptor>,
    pub(super) accepted_authorization_slots: BTreeSet<LifecycleAuthorizationSlotForm>,
    pub(super) emitted_outcome_forms: BTreeSet<LifecycleOutcomeFormDescriptor>,
    pub(super) accepted_finality_modes: BTreeSet<LifecycleFinalityMode>,
    pub(super) finality_declaration: LifecycleFinalityDeclaration,
    pub(super) crash_repeating_operations: BTreeSet<LifecycleOperationKind>,
}
