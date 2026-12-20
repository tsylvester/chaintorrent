//! Closed bounded form descriptors, plan parameters, operational call bounds, static member declaration, parameter structs, return aliases, and secret-free validation error for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface_identifiers::{
    HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsDeclarationDomain,
    PlatformPathsIdentifier, PlatformPathsInheritedProperty, PlatformPathsInputSlot,
    PlatformPathsIrreversibilityMode, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
};

/// Boundary constructor parameters for [`StoreRootPathByteLimit::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootPathByteLimitConstructorParams {
    /// Requested maximum path length ceiling in bytes within `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]`.
    pub max_path_bytes: u16,
}

/// Validated store-root path-byte ceiling bounded within `[MIN_STORE_ROOT_PATH_BYTES, MAX_STORE_ROOT_PATH_BYTES]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootPathByteLimit {
    /// Private validated ceiling in bytes.
    pub(super) max_path_bytes: u16,
}

/// Two-arm validation return type for [`StoreRootPathByteLimit::try_new`].
pub type StoreRootPathByteLimitReturn =
    Result<StoreRootPathByteLimit, PlatformPathsDeclarationError>;

/// Host architecture and principal-exclusive permission scope carried inside [`HostTargetFormDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetSpec {
    /// Target host CPU architecture (`SI-03`).
    pub architecture: HostArchitectureIdentifier,
    /// Principal-exclusive permission scope enforced across discovered store roots (`SI-05`).
    pub permission_scope: PrincipalPermissionScope,
}

/// Closed host-target form descriptor pairing absolute path syntax with [`HostTargetSpec`] without enumerating family members (`SI-03`, `SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostTargetFormDescriptor {
    /// POSIX absolute host target carrying architecture and permission scope.
    PosixAbsolute(HostTargetSpec),
    /// Windows absolute host target carrying architecture and permission scope.
    WindowsAbsolute(HostTargetSpec),
}

/// Boundary constructor parameters for [`StoreRootSlotSpec::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootSlotSpecConstructorParams {
    /// Absolute host path syntax shared by the store-root slot.
    pub path_syntax: PathSyntaxKind,
    /// Principal-exclusive permission scope enforced on the store-root slot.
    pub permission_scope: PrincipalPermissionScope,
    /// Raw requested path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_path_bytes: u16,
}

/// Pre-validated constructor parameters for [`StoreRootSlotSpec::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootSlotSpecParams {
    /// Absolute host path syntax shared by the store-root slot.
    pub path_syntax: PathSyntaxKind,
    /// Principal-exclusive permission scope enforced on the store-root slot.
    pub permission_scope: PrincipalPermissionScope,
    /// Previously validated store-root path-byte ceiling.
    pub path_byte_limit: StoreRootPathByteLimit,
}

/// Validated per-slot specification shared uniformly across all six `ST-02` store-root descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootSlotSpec {
    /// Absolute host path syntax for the store root.
    pub(super) path_syntax: PathSyntaxKind,
    /// Principal-exclusive permission scope for the store root.
    pub(super) permission_scope: PrincipalPermissionScope,
    /// Validated path-byte ceiling for the store root.
    pub(super) path_byte_limit: StoreRootPathByteLimit,
}

/// Two-arm validation return type for [`StoreRootSlotSpec::try_new`].
pub type StoreRootSlotSpecReturn = Result<StoreRootSlotSpec, PlatformPathsDeclarationError>;

/// Constructor parameters for [`StoreRootFormDescriptor::for_kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootFormDescriptorParams {
    /// Which of the six `ST-02` store-root variants to construct.
    pub store_root_kind: StoreRootKind,
    /// Validated uniform slot specification carried by the variant.
    pub spec: StoreRootSlotSpec,
}

/// Closed form descriptor for one of the six `ST-02` repointable store-root directories (`SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreRootFormDescriptor {
    /// Configuration directory store-root form.
    Config(StoreRootSlotSpec),
    /// Plaintext content-addressed store-root form.
    PlaintextCas(StoreRootSlotSpec),
    /// Owned ciphertext store-root form.
    CiphertextStore(StoreRootSlotSpec),
    /// Job and idempotency store-root form.
    JobStore(StoreRootSlotSpec),
    /// Logs and metrics store-root form.
    LogsAndMetrics(StoreRootSlotSpec),
    /// Principal-isolated repointable temporary directory form.
    Temporary(StoreRootSlotSpec),
}

/// Constructor parameters for [`OutputFieldInheritance::for_property`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutputFieldInheritanceParams {
    /// Output `ST-02` store-root slot receiving the inherited property.
    pub output_slot: StoreRootKind,
    /// Inherited property whose source input slot is determined by [`PlatformPathsInheritedProperty::source_input_slot`].
    pub inherited_property: PlatformPathsInheritedProperty,
}

/// Deterministic output-slot inheritance record binding one [`StoreRootKind`] and [`PlatformPathsInheritedProperty`] to its owning [`PlatformPathsInputSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutputFieldInheritance {
    /// Output store-root slot.
    pub(super) output_slot: StoreRootKind,
    /// Inherited property on `output_slot`.
    pub(super) inherited_property: PlatformPathsInheritedProperty,
    /// Input slot from which `inherited_property` is inherited.
    pub(super) source_input_slot: PlatformPathsInputSlot,
}

/// Closed input-slot form bundle accepted by the `platform-paths-port` family (`SI-03`, `SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsInputForms {
    /// Admitted holder principal identifier form descriptor (`SI-05`).
    pub holder_principal: PrincipalIdFormDescriptor,
    /// Admitted host target form descriptor (`SI-03`, `SI-05`).
    pub host_target: HostTargetFormDescriptor,
}

/// Constructor parameters for [`PlatformPathsOutputForms::from_uniform_slot_spec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UniformOutputFormsParams {
    /// Admitted holder principal identifier form descriptor inherited by all six store roots.
    pub holder_principal: PrincipalIdFormDescriptor,
    /// Validated uniform slot specification shared by all six `ST-02` store roots.
    pub slot_spec: StoreRootSlotSpec,
}

/// Boundary constructor parameters for [`PlatformPathsOutputForms::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsOutputFormsConstructorParams {
    /// Admitted holder principal identifier form descriptor.
    pub holder_principal: PrincipalIdFormDescriptor,
    /// Candidate map of `ST-02` store-root kinds to store-root form descriptors.
    pub store_roots: BTreeMap<StoreRootKind, StoreRootFormDescriptor>,
    /// Candidate set of output-field inheritance declarations.
    pub inheritance: BTreeSet<OutputFieldInheritance>,
}

/// Validated output-slot form bundle covering all six `ST-02` repointable store roots with uniform [`StoreRootSlotSpec`] and complete `18`-entry [`OutputFieldInheritance`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-OUTPUT-FORMS-UNIFORM-CONSTRUCT, BRANCH-OUTPUT-FIELD-INHERITANCE-COMPLETE-SET
/// // Contract: PlatformPathsOutputForms::from_uniform_slot_spec populates all six ST-02 store-root descriptors and all 18 output-field inheritance entries.
/// // Arrange: validated POSIX HolderUserExclusive 512-byte StoreRootSlotSpec and PrincipalIdFormDescriptor::EvmBytes20.
/// // Act: construct PlatformPathsOutputForms via from_uniform_slot_spec.
/// // Assert: store_roots has 6 entries, inheritance has 18 entries, and store_root(StoreRootKind::Config).max_path_bytes() is 512.
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsDeclarationError, PlatformPathsOutputForms,
///     PrincipalPermissionScope, ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootSlotSpec,
///     StoreRootSlotSpecConstructorParams, UniformOutputFormsParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let slot_spec = StoreRootSlotSpec::try_new(StoreRootSlotSpecConstructorParams {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///     max_path_bytes: 512,
/// })?;
///
/// // Act
/// let output_forms = PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
///     holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
///     slot_spec,
/// });
///
/// // Assert
/// assert_eq!(output_forms.store_roots().len(), ST02_STORE_ROOT_COUNT);
/// assert_eq!(output_forms.inheritance().len(), 18);
/// assert_eq!(output_forms.store_root(StoreRootKind::Config).max_path_bytes(), 512);
/// Ok::<(), PlatformPathsDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsOutputForms {
    /// Admitted holder principal identifier form descriptor.
    pub(super) holder_principal: PrincipalIdFormDescriptor,
    /// Uniform validated slot specification shared by every store root.
    pub(super) slot_spec: StoreRootSlotSpec,
    /// Complete validated map of all six `ST-02` store-root descriptors.
    pub(super) store_roots: BTreeMap<StoreRootKind, StoreRootFormDescriptor>,
    /// Complete validated `18`-element output-field inheritance set.
    pub(super) inheritance: BTreeSet<OutputFieldInheritance>,
}

/// Two-arm validation return type for [`PlatformPathsOutputForms::try_new`].
pub type PlatformPathsOutputFormsReturn =
    Result<PlatformPathsOutputForms, PlatformPathsDeclarationError>;

/// Boundary constructor parameters for [`PlatformPathsPlanParameters::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPlanParametersConstructorParams {
    /// Planned absolute path syntax (`SI-03`).
    pub target_path_syntax: PathSyntaxKind,
    /// Planned host CPU architecture (`SI-03`).
    pub target_architecture: HostArchitectureIdentifier,
    /// Planned principal-exclusive permission scope (`SI-05`).
    pub permission_scope: PrincipalPermissionScope,
    /// Planned path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_path_bytes: u16,
}

/// Validated holder-scoped OS discovery plan parameters consumed by acceptance and plan fold (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPlanParameters {
    /// Planned absolute path syntax.
    pub(super) target_path_syntax: PathSyntaxKind,
    /// Planned host CPU architecture.
    pub(super) target_architecture: HostArchitectureIdentifier,
    /// Planned principal-exclusive permission scope.
    pub(super) permission_scope: PrincipalPermissionScope,
    /// Validated path-byte ceiling.
    pub(super) path_byte_limit: StoreRootPathByteLimit,
}

/// Two-arm validation return type for [`PlatformPathsPlanParameters::try_new`].
pub type PlatformPathsPlanParametersReturn =
    Result<PlatformPathsPlanParameters, PlatformPathsDeclarationError>;

/// Boundary constructor parameters for [`PlatformPathsCallBounds::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallBoundsConstructorParams {
    /// Per-call OS discovery deadline in milliseconds within `[MIN_DISCOVERY_DEADLINE_MILLIS, MAX_DISCOVERY_DEADLINE_MILLIS]`.
    pub deadline_millis: u64,
    /// Maximum retry attempts in `0..=MAX_DISCOVERY_RETRY_ATTEMPTS`.
    pub max_retry_attempts: u8,
    /// Base retry backoff in milliseconds (`0` when `max_retry_attempts == 0`; otherwise in `[MIN_RETRY_BACKOFF_MILLIS, MAX_RETRY_BACKOFF_MILLIS]`).
    pub retry_base_backoff_millis: u64,
    /// Transient failure classes eligible for retry (empty when `max_retry_attempts == 0`; non-empty when retries are enabled).
    pub retryable_transient_failures: BTreeSet<PlatformPathsTransientFailureClass>,
}

/// Validated operational adapter call bounds admitted at settings admission and passed to post-fold OS adapter constructors.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallBounds {
    /// Admitted per-call OS discovery deadline in milliseconds.
    pub(super) deadline_millis: u64,
    /// Admitted retry attempt ceiling.
    pub(super) max_retry_attempts: u8,
    /// Admitted base retry backoff in milliseconds.
    pub(super) retry_base_backoff_millis: u64,
    /// Admitted retryable transient failure classes.
    pub(super) retryable_transient_failures: BTreeSet<PlatformPathsTransientFailureClass>,
}

/// Two-arm validation return type for [`PlatformPathsCallBounds::try_new`].
pub type PlatformPathsCallBoundsReturn =
    Result<PlatformPathsCallBounds, PlatformPathsDeclarationError>;

/// Pre-validated constructor parameters for [`PlatformPathsMemberDeclaration::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPlatformPathsMemberDeclarationParams {
    /// Closed family member identifier (`SI-03`).
    pub member: PlatformPathsIdentifier,
    /// Absolute path syntax produced by this adapter member.
    pub path_syntax: PathSyntaxKind,
    /// Guaranteed primary accepted holder principal form (`SI-05`).
    pub primary_principal_form: PrincipalIdFormDescriptor,
    /// Optional additional accepted holder principal forms.
    pub additional_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Guaranteed primary supported host CPU architecture (`SI-03`).
    pub primary_architecture: HostArchitectureIdentifier,
    /// Optional additional supported host CPU architectures.
    pub additional_architectures: BTreeSet<HostArchitectureIdentifier>,
    /// Guaranteed primary supported principal-exclusive permission scope (`SI-05`).
    pub primary_permission_scope: PrincipalPermissionScope,
    /// Optional additional supported principal-exclusive permission scopes.
    pub additional_permission_scopes: BTreeSet<PrincipalPermissionScope>,
    /// Pre-validated maximum supported path-byte ceiling.
    pub max_supported_path_bytes: StoreRootPathByteLimit,
    /// Guaranteed primary admitted non-`SagaRun` execution idempotency scope.
    pub primary_execution_scope: ExecutionIdempotencyScopeKind,
    /// Optional additional admitted non-`SagaRun` execution idempotency scopes.
    pub additional_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Declared transient failure classes eligible for bounded retry.
    pub retryable_transient_failures: BTreeSet<PlatformPathsTransientFailureClass>,
}

/// Boundary constructor parameters for [`PlatformPathsMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsMemberDeclarationConstructorParams {
    /// Closed family member identifier (`SI-03`).
    pub member: PlatformPathsIdentifier,
    /// Absolute path syntax produced by this adapter member.
    pub path_syntax: PathSyntaxKind,
    /// Non-empty set of accepted holder principal forms (`SI-05`).
    pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty set of supported host CPU architectures (`SI-03`).
    pub supported_architectures: BTreeSet<HostArchitectureIdentifier>,
    /// Non-empty set of supported principal-exclusive permission scopes (`SI-05`).
    pub supported_permission_scopes: BTreeSet<PrincipalPermissionScope>,
    /// Raw maximum supported path-byte ceiling validated through [`StoreRootPathByteLimit::try_new`].
    pub max_supported_path_bytes: u16,
    /// Required cross-slot invariant set (must include every [`PlatformPathsSlotRelation::ALL`] variant).
    pub required_slot_relations: BTreeSet<PlatformPathsSlotRelation>,
    /// Non-empty set of admitted non-`SagaRun` execution idempotency scopes.
    pub admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Declared transient failure classes eligible for bounded retry.
    pub retryable_transient_failures: BTreeSet<PlatformPathsTransientFailureClass>,
    /// Declared irreversibility mode ([`PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`]).
    pub irreversibility_mode: PlatformPathsIrreversibilityMode,
    /// Whether crash repetition is safe (must be `true` on this read-only family).
    pub crash_repetition_safe: bool,
    /// Whether the adapter can raise post-admission runtime refusal (must be `true` for a host-boundary adapter).
    pub can_raise_post_admission_refusal: bool,
    /// Whether the adapter can refuse after an irreversible own effect (must be `false` on this read-only family).
    pub can_refuse_after_own_effect: bool,
    /// Whether the adapter declares inner family selections (must be `false` on a leaf OS-boundary adapter).
    pub has_inner_family_selections: bool,
}

/// Validated static member declaration published by each OS platform-paths adapter (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-MEMBER-DECL-FROM-VALIDATED
/// // Contract: PlatformPathsMemberDeclaration::from_validated constructs a valid read-only leaf-adapter declaration carrying all four required slot relations.
/// // Arrange: ValidatedPlatformPathsMemberDeclarationParams for Linux POSIX x86_64 with max_limit byte ceiling.
/// // Act: construct PlatformPathsMemberDeclaration::from_validated.
/// // Assert: member is Linux, required_slot_relations has all 4 invariants, crash_repetition_safe is true, and can_refuse_after_own_effect is false.
/// use std::collections::BTreeSet;
///
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PlatformPathsIdentifier,
///     PlatformPathsMemberDeclaration, PlatformPathsSlotRelation, PrincipalPermissionScope,
///     StoreRootPathByteLimit, ValidatedPlatformPathsMemberDeclarationParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let params = ValidatedPlatformPathsMemberDeclarationParams {
///     member: PlatformPathsIdentifier::Linux,
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     primary_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     additional_principal_forms: BTreeSet::new(),
///     primary_architecture: HostArchitectureIdentifier::X86_64,
///     additional_architectures: BTreeSet::new(),
///     primary_permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///     additional_permission_scopes: BTreeSet::new(),
///     max_supported_path_bytes: StoreRootPathByteLimit::max_limit(),
///     primary_execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///     additional_execution_scopes: BTreeSet::new(),
///     retryable_transient_failures: BTreeSet::new(),
/// };
///
/// // Act
/// let declaration = PlatformPathsMemberDeclaration::from_validated(params);
///
/// // Assert
/// assert_eq!(declaration.member(), PlatformPathsIdentifier::Linux);
/// assert_eq!(
///     declaration.required_slot_relations().len(),
///     PlatformPathsSlotRelation::ALL.len()
/// );
/// assert!(declaration.crash_repetition_safe());
/// assert!(!declaration.can_refuse_after_own_effect());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsMemberDeclaration {
    /// Closed family member identifier.
    pub(super) member: PlatformPathsIdentifier,
    /// Absolute path syntax produced by this member.
    pub(super) path_syntax: PathSyntaxKind,
    /// Non-empty set of accepted holder principal forms.
    pub(super) accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty set of supported host CPU architectures.
    pub(super) supported_architectures: BTreeSet<HostArchitectureIdentifier>,
    /// Non-empty set of supported principal-exclusive permission scopes.
    pub(super) supported_permission_scopes: BTreeSet<PrincipalPermissionScope>,
    /// Validated maximum supported path-byte ceiling.
    pub(super) max_supported_path_bytes: StoreRootPathByteLimit,
    /// Complete set of all four required cross-slot relations.
    pub(super) required_slot_relations: BTreeSet<PlatformPathsSlotRelation>,
    /// Non-empty set of admitted non-`SagaRun` execution scopes.
    pub(super) admitted_execution_scopes: BTreeSet<ExecutionIdempotencyScopeKind>,
    /// Declared transient failure classes eligible for bounded retry.
    pub(super) retryable_transient_failures: BTreeSet<PlatformPathsTransientFailureClass>,
    /// Read-only non-irreversible mode marker.
    pub(super) irreversibility_mode: PlatformPathsIrreversibilityMode,
    /// Always `true` on validated declarations.
    pub(super) crash_repetition_safe: bool,
    /// Always `true` on validated host-boundary declarations.
    pub(super) can_raise_post_admission_refusal: bool,
    /// Always `false` on validated read-only declarations.
    pub(super) can_refuse_after_own_effect: bool,
    /// Always `false` on validated leaf adapter declarations.
    pub(super) has_inner_family_selections: bool,
}

/// Two-arm validation return type for [`PlatformPathsMemberDeclaration::try_new`].
pub type PlatformPathsMemberDeclarationReturn =
    Result<PlatformPathsMemberDeclaration, PlatformPathsDeclarationError>;

/// Secret-free, uniquely owned leaf validation error for [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformPathsDeclarationError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose spelling admission refused the text.
        domain: PlatformPathsDeclarationDomain,
    },
    /// Boundary wire code (`0_u8` or out-of-range) matched no member in `domain`.
    UnknownWireCode {
        /// Identifier domain whose wire-code admission refused the byte.
        domain: PlatformPathsDeclarationDomain,
        /// Rejected raw wire-code byte.
        wire_code: u8,
    },
    /// Requested path-byte ceiling lies outside `[min_allowed, max_allowed]`.
    PathBytesOutOfBounds {
        /// Rejected path-byte ceiling.
        max_path_bytes: u16,
        /// Inclusive lower bound (`MIN_STORE_ROOT_PATH_BYTES`).
        min_allowed: u16,
        /// Inclusive upper bound (`MAX_STORE_ROOT_PATH_BYTES`).
        max_allowed: u16,
    },
    /// Output forms omitted a required `ST-02` store-root descriptor.
    MissingStoreRootDescriptor {
        /// First canonical `ST-02` store-root kind absent from `store_roots`.
        missing_root: StoreRootKind,
    },
    /// Output forms mapped `slot` to a [`StoreRootFormDescriptor`] of a different [`StoreRootKind`].
    StoreRootDescriptorKindMismatch {
        /// Map key slot whose descriptor variant mismatched.
        slot: StoreRootKind,
        /// Actual variant kind carried by the descriptor value.
        actual_kind: StoreRootKind,
    },
    /// Output forms assigned a [`StoreRootSlotSpec`] to `slot` that differed from [`StoreRootKind::Config`].
    InconsistentStoreRootSlotSpec {
        /// First canonical store-root slot whose `StoreRootSlotSpec` diverged from `Config`.
        slot: StoreRootKind,
    },
    /// Output forms carried an inheritance set differing from [`OutputFieldInheritance::all_store_root_inheritances`].
    IncompleteOutputFieldInheritance,
    /// Discovery call deadline lies outside `[min_allowed, max_allowed]`.
    DeadlineMillisOutOfBounds {
        /// Rejected deadline in milliseconds.
        deadline_millis: u64,
        /// Inclusive lower bound (`MIN_DISCOVERY_DEADLINE_MILLIS`).
        min_allowed: u64,
        /// Inclusive upper bound (`MAX_DISCOVERY_DEADLINE_MILLIS`).
        max_allowed: u64,
    },
    /// Discovery retry attempts exceeded `max_allowed`.
    RetryAttemptsExceedMaximum {
        /// Rejected retry attempt budget.
        max_retry_attempts: u8,
        /// Inclusive upper bound (`MAX_DISCOVERY_RETRY_ATTEMPTS`).
        max_allowed: u8,
    },
    /// `max_retry_attempts == 0` was paired with a non-zero backoff or non-empty transient failure set.
    RetryConfigInconsistentWithZeroAttempts,
    /// Base retry backoff lies outside `[min_allowed, max_allowed]` while retries are enabled.
    RetryBackoffMillisOutOfBounds {
        /// Rejected base retry backoff in milliseconds.
        retry_base_backoff_millis: u64,
        /// Inclusive lower bound (`MIN_RETRY_BACKOFF_MILLIS`).
        min_allowed: u64,
        /// Inclusive upper bound (`MAX_RETRY_BACKOFF_MILLIS`).
        max_allowed: u64,
    },
    /// Retries were enabled without naming at least one [`PlatformPathsTransientFailureClass`].
    EmptyRetryableTransientFailures,
    /// Member declaration accepted zero holder principal forms.
    EmptyAcceptedPrincipalForms,
    /// Member declaration supported zero host CPU architectures.
    EmptySupportedArchitectures,
    /// Member declaration supported zero principal-exclusive permission scopes.
    EmptySupportedPermissionScopes,
    /// Member declaration omitted a mandatory cross-slot relation.
    IncompleteRequiredSlotRelations {
        /// First canonical [`PlatformPathsSlotRelation`] absent from `required_slot_relations`.
        missing_relation: PlatformPathsSlotRelation,
    },
    /// Member declaration admitted zero non-`SagaRun` execution idempotency scopes.
    EmptyAdmittedExecutionScopes,
    /// Read-only member declaration claimed `crash_repetition_safe == false`.
    NonCrashSafeReadOnlyDeclaration,
    /// Host-boundary adapter declaration claimed `can_raise_post_admission_refusal == false`.
    PostAdmissionRefusalMustBeDeclared,
    /// Read-only member declaration claimed `can_refuse_after_own_effect == true`.
    PostEffectRefusalImpossibleForReadOnlyPort,
    /// Leaf OS-boundary adapter declaration claimed `has_inner_family_selections == true`.
    InnerFamilySelectionForbiddenOnLeafAdapter,
}
