//! Bounded value objects, closed form descriptors, output-form inheritance, stage plan parameters, and `compensable` member declarations for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use super::interface::{
    RedirectBackupPolicy, RedirectCrashRepetitionMode, RedirectCrossSlotRelation,
    RedirectFinalityMode, RedirectIdentifier, RedirectInnerSelectionPosture, RedirectInputSlot,
    RedirectOperationKind, RedirectScope, RedirectSnapshotInheritedField,
    RedirectSnapshotLifecycleState, RedirectTargetBindingKind,
};
use super::interface_runtime::RedirectDeclarationError;

/// Constructor input parameters for [`RedirectLoopbackPort::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectLoopbackPortConstructorParams {
    /// Candidate loopback TCP port bounded to `MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT`.
    pub port: u16,
}

/// Validated unprivileged loopback TCP port (`1_024..=65_535`) targeted by a package-manager registry redirect (`SI-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, BRANCH-LOOPBACK-PORT-VALID, BRANCH-LOOPBACK-PORT-PRIVILEGED-OR-ZERO
/// // Contract: RedirectLoopbackPort::try_new admits ports 1_024..=65_535 and refuses port 0 and privileged ports 1..=1_023.
/// // Arrange: valid port 4_873 and privileged port 443.
/// // Act: construct RedirectLoopbackPort values via try_new.
/// // Assert: port 4_873 succeeds with get() == 4_873 while port 443 returns PrivilegedOrZeroLoopbackPort { port: 443 }.
/// use redirect_port::declaration::{
///     RedirectDeclarationError, RedirectLoopbackPort, RedirectLoopbackPortConstructorParams,
/// };
///
/// // Arrange
/// let valid_params = RedirectLoopbackPortConstructorParams { port: 4_873 };
/// let privileged_params = RedirectLoopbackPortConstructorParams { port: 443 };
///
/// // Act
/// let admitted = RedirectLoopbackPort::try_new(valid_params)?;
/// let refused = RedirectLoopbackPort::try_new(privileged_params);
///
/// // Assert
/// assert_eq!(admitted.get(), 4_873);
/// assert_eq!(
///     refused,
///     Err(RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 443 })
/// );
/// # Ok::<(), RedirectDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectLoopbackPort {
    pub(super) port: u16,
}

/// Two-arm outcome returned by [`RedirectLoopbackPort::try_new`].
pub type RedirectLoopbackPortReturn = Result<RedirectLoopbackPort, RedirectDeclarationError>;

/// Constructor input parameters for [`RedirectPassthroughCount::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPassthroughCountConstructorParams {
    /// Candidate preserved `@scope:registry` and private-registry rule count (`0..=MAX_PASSTHROUGH_SCOPE_COUNT`).
    pub count: u16,
}

/// Validated bounded count of preserved `@scope:registry` and private-registry passthrough rules (`0..=256`, `SI-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPassthroughCount {
    pub(super) count: u16,
}

/// Two-arm outcome returned by [`RedirectPassthroughCount::try_new`].
pub type RedirectPassthroughCountReturn =
    Result<RedirectPassthroughCount, RedirectDeclarationError>;

/// Constructor input parameters for [`RedirectPresenceNonceLength::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPresenceNonceLengthParams {
    /// Candidate presence-confirmation nonce byte length (`16..=128`).
    pub declared_byte_length: usize,
}

/// Validated presence-confirmation nonce byte width (`16..=128`) projecting onto [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor::PublicUnscoped`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPresenceNonceLength {
    pub(super) declared_byte_length: usize,
}

/// Two-arm outcome returned by [`RedirectPresenceNonceLength::try_new`] and [`RedirectPresenceNonceLength::from_single_use_form`].
pub type RedirectPresenceNonceLengthReturn =
    Result<RedirectPresenceNonceLength, RedirectDeclarationError>;

/// Narrowed present-host-configuration Merkle root form excluding `PlaintextAbsent`, `Ciphertext`, `Sidecar`, and `ClaimSet` by construction (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectPresentRootForm {
    /// Public universal `CT-MERKLE-512-4K-V1` plaintext commitment form.
    PlaintextPublicCtMerkle512 {
        /// Canonical Merkle framing codec.
        codec_kind: MerkleCodecKind,
    },
    /// Keyed-disclosure plaintext commitment form under `scheme_id`.
    PlaintextKeyed {
        /// Deployment commitment scheme.
        scheme_id: CommitmentSchemeId,
        /// Canonical Merkle framing codec.
        codec_kind: MerkleCodecKind,
    },
}

/// Two-arm outcome returned by [`RedirectPresentRootForm::try_from_merkle_root_form`].
pub type RedirectPresentRootFormReturn = Result<RedirectPresentRootForm, RedirectDeclarationError>;

/// Boundary admission parameters for [`RedirectScopedBindingForm::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectScopedBindingFormParams {
    /// Target [`RedirectScope`].
    pub scope: RedirectScope,
    /// Optional committed directory-root Merkle form required on `Project`/`Workspace`, forbidden on `User`, and optional on `Proxy`/`CustomRegistry`.
    pub directory_root_form: Option<RedirectPresentRootForm>,
}

/// Closed scoped-binding form making illegal `(RedirectScope, directory_root_form)` pairings unrepresentable (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-SCOPED-BINDING-FORM-ADMITTED, BRANCH-SCOPED-BINDING-FORM-USER-WITH-DIRECTORY-REFUSED, BRANCH-SCOPED-BINDING-FORM-DIRECTORY-SCOPE-MISSING-ROOT
/// // Contract: RedirectScopedBindingForm::try_new admits valid (scope, directory_root_form) pairings and refuses User with a directory root or Project without one.
/// // Arrange: PlaintextPublicCtMerkle512 root form, valid Project params, User with directory root, and Project without directory root.
/// // Act: evaluate RedirectScopedBindingForm::try_new across all three parameter combinations.
/// // Assert: valid Project returns RedirectScopedBindingForm::Project, User with root returns ScopeDisallowsDirectoryRoot, and Project without root returns ScopeRequiresDirectoryRoot.
/// use protocol_products::merkle_commitment::MerkleCodecKind;
/// use redirect_port::declaration::{
///     RedirectDeclarationError, RedirectPresentRootForm, RedirectScope, RedirectScopedBindingForm,
///     RedirectScopedBindingFormParams, RedirectTargetBindingKind,
/// };
///
/// // Arrange
/// let root_form = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
///     codec_kind: MerkleCodecKind::FieldFrame,
/// };
///
/// // Act
/// let project_form = RedirectScopedBindingForm::try_new(RedirectScopedBindingFormParams {
///     scope: RedirectScope::Project,
///     directory_root_form: Some(root_form),
/// })?;
/// let user_err = RedirectScopedBindingForm::try_new(RedirectScopedBindingFormParams {
///     scope: RedirectScope::User,
///     directory_root_form: Some(root_form),
/// });
/// let project_err = RedirectScopedBindingForm::try_new(RedirectScopedBindingFormParams {
///     scope: RedirectScope::Project,
///     directory_root_form: None,
/// });
///
/// // Assert
/// assert_eq!(project_form.scope(), RedirectScope::Project);
/// assert_eq!(
///     project_form.target_binding_kind(),
///     RedirectTargetBindingKind::DirectoryRootCommitted
/// );
/// assert_eq!(project_form.directory_root_form(), Some(root_form));
/// assert_eq!(
///     user_err,
///     Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
///         scope: RedirectScope::User,
///     })
/// );
/// assert_eq!(
///     project_err,
///     Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot {
///         scope: RedirectScope::Project,
///     })
/// );
/// # Ok::<(), RedirectDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectScopedBindingForm {
    /// User-level configuration with no directory-root commitment.
    User,
    /// Project-level configuration committed to `directory_root_form`.
    Project {
        /// Committed project directory-root form.
        directory_root_form: RedirectPresentRootForm,
    },
    /// Workspace-level configuration committed to `directory_root_form`.
    Workspace {
        /// Committed workspace directory-root form.
        directory_root_form: RedirectPresentRootForm,
    },
    /// User-level proxy configuration with no directory-root commitment.
    ProxyUser,
    /// Directory-scoped proxy configuration committed to `directory_root_form`.
    ProxyDirectory {
        /// Committed proxy directory-root form.
        directory_root_form: RedirectPresentRootForm,
    },
    /// User-level custom-registry configuration with no directory-root commitment.
    CustomRegistryUser,
    /// Directory-scoped custom-registry configuration committed to `directory_root_form`.
    CustomRegistryDirectory {
        /// Committed custom-registry directory-root form.
        directory_root_form: RedirectPresentRootForm,
    },
}

/// Two-arm outcome returned by [`RedirectScopedBindingForm::try_new`] and [`super::RedirectScopedBinding::scoped_binding_form`].
pub type RedirectScopedBindingFormReturn =
    Result<RedirectScopedBindingForm, RedirectDeclarationError>;

/// Closed consent-slot form descriptor distinguishing saga-governed transitions from single-use presence-confirmed transitions (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectConsentSlotForm {
    /// Unattended saga-governed transition carrying no presence-confirmation nonce.
    SagaGoverned,
    /// Operator presence-confirmed transition carrying a single-use nonce of width `nonce_length`.
    PresenceConfirmed {
        /// Validated presence-confirmation nonce byte width (`16..=128`).
        nonce_length: RedirectPresenceNonceLength,
    },
}

/// Two-arm outcome returned by [`RedirectConsentSlotForm::validate_for_operation`].
pub type RedirectConsentSlotFormCheckReturn =
    Result<RedirectConsentSlotForm, RedirectDeclarationError>;

/// Two-arm outcome returned by [`super::RedirectConsentInput::slot_form`].
pub type RedirectConsentSlotFormReturn = Result<RedirectConsentSlotForm, RedirectDeclarationError>;

/// Closed stage scope form descriptor computable strictly from declarations and plan parameters (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectScopeForm {
    /// Target package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Closed scoped-binding form pairing scope and optional directory-root commitment form.
    pub scoped_binding: RedirectScopedBindingForm,
    /// Backup-snapshot drift policy.
    pub backup_policy: RedirectBackupPolicy,
    /// Authorizing control principal form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Present host configuration commitment form.
    pub applied_config_root_form: RedirectPresentRootForm,
}

/// Closed backup-snapshot form descriptor computable strictly from declarations, input forms, and plan parameters (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectBackupSnapshotForm {
    /// Target package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Closed scoped-binding form pairing scope and optional directory-root commitment form.
    pub scoped_binding: RedirectScopedBindingForm,
    /// Backup-snapshot drift policy.
    pub backup_policy: RedirectBackupPolicy,
    /// Authorizing control principal form descriptor.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Present host configuration commitment form governing both prior present baseline and applied config roots.
    pub config_root_form: RedirectPresentRootForm,
    /// Recorded `compensable` saga lifecycle state of the snapshot.
    pub lifecycle_state: RedirectSnapshotLifecycleState,
}

/// Closed tuple of all three input slot forms accepted by a `redirect-port` call (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectInputSlotForms {
    /// Target scope, binding, backup policy, principal, and root-form slot.
    pub scope_target: RedirectScopeForm,
    /// Consent slot form (`PresenceConfirmed` or `SagaGoverned`).
    pub consent_nonce: RedirectConsentSlotForm,
    /// Optional prior backup-snapshot form (`None` on `BackupAndApply`; `Some` on `CompensateRestore` and `FinalizeRedirect`).
    pub prior_snapshot: Option<RedirectBackupSnapshotForm>,
}

/// Two-arm outcome returned by [`super::RedirectInput::input_slot_forms`].
pub type RedirectInputSlotFormsReturn = Result<RedirectInputSlotForms, RedirectDeclarationError>;

/// Infallible derivation parameters consumed by [`RedirectOutputSlotForms::from_validated_slots`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectOutputSlotFormsParams {
    /// Executed redirect operation determining lifecycle state and snapshot field inheritance source slot.
    pub operation: RedirectOperationKind,
    /// Validated stage scope form.
    pub scope_form: RedirectScopeForm,
}

/// Closed output slot forms and complete input-slot field-inheritance table for a `redirect-port` transition (`IC-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectOutputSlotForms {
    /// Executed redirect operation.
    pub operation: RedirectOperationKind,
    /// Active stage scope form echoed on output.
    pub active_scope_form: RedirectScopeForm,
    /// Emitted backup-snapshot form descriptor.
    pub backup_snapshot_form: RedirectBackupSnapshotForm,
    /// Complete map from every [`RedirectSnapshotInheritedField`] to its source [`RedirectInputSlot`].
    pub snapshot_inheritance: BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot>,
}

/// Closed stage plan parameters controlling `redirect-port` acceptance and execution (`SI-07`, `IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectStagePlanParams {
    /// Planned redirect operation.
    pub operation: RedirectOperationKind,
    /// Planned redirect scope.
    pub scope: RedirectScope,
    /// Planned backup-snapshot drift policy.
    pub backup_policy: RedirectBackupPolicy,
    /// Planned irreversible-effect finality mode (must be [`RedirectFinalityMode::Compensable`]).
    pub finality_mode: RedirectFinalityMode,
    /// Whether saga compensation is wired for this stage.
    pub compensation_wired: bool,
    /// Whether saga finalizer is wired for this stage.
    pub finalizer_wired: bool,
    /// Whether crash repetition is permitted by the plan.
    pub allow_crash_repetition: bool,
    /// Planned unprivileged loopback TCP port (`1_024..=65_535`).
    pub loopback_port: RedirectLoopbackPort,
}

/// Constructor input parameters for [`RedirectMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectMemberDeclarationParams {
    /// Closed package-manager redirect member identifier.
    pub identifier: RedirectIdentifier,
    /// Non-empty set of admitted [`RedirectScope`] values.
    pub accepted_scopes: BTreeSet<RedirectScope>,
    /// Non-empty set of admitted [`RedirectTargetBindingKind`] values compatible with every accepted scope.
    pub accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>,
    /// Non-empty set of admitted [`RedirectBackupPolicy`] values.
    pub accepted_backup_policies: BTreeSet<RedirectBackupPolicy>,
    /// Non-empty set of admitted [`PrincipalIdFormDescriptor`] values.
    pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    /// Non-empty set of admitted [`CommitmentSchemeId`] values.
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Non-empty set of admitted [`MerkleCodecKind`] values.
    pub accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    /// Complete cohesive set containing all [`RedirectOperationKind::ALL`] variants.
    pub accepted_operations: BTreeSet<RedirectOperationKind>,
    /// Complete set containing all [`RedirectCrossSlotRelation::ALL`] variants.
    pub required_relations: BTreeSet<RedirectCrossSlotRelation>,
    /// Inclusive lower bound on presence-confirmation nonce byte width.
    pub min_presence_nonce_bytes: RedirectPresenceNonceLength,
    /// Inclusive upper bound on presence-confirmation nonce byte width (`>= min_presence_nonce_bytes`).
    pub max_presence_nonce_bytes: RedirectPresenceNonceLength,
    /// Inner-family selection posture (`RedirectInnerSelectionPosture::None`).
    pub inner_selection_posture: RedirectInnerSelectionPosture,
    /// Whether the member performs an irreversible host side effect (must be `true`).
    pub performs_irreversible_effect: bool,
    /// Declared finality mode (must be [`RedirectFinalityMode::Compensable`]).
    pub finality_mode: RedirectFinalityMode,
    /// Declared crash-repetition posture.
    pub crash_repetition_mode: RedirectCrashRepetitionMode,
    /// Whether the member may refuse after plan admission (must be `true`).
    pub can_raise_post_admission_refusal: bool,
    /// Whether a post-effect refusal can follow an applied host mutation.
    pub post_effect_refusal_possible: bool,
}

/// Validated `compensable` package-manager redirect member declaration (`SI-07`, `IC-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectMemberDeclaration {
    pub(super) identifier: RedirectIdentifier,
    pub(super) accepted_scopes: BTreeSet<RedirectScope>,
    pub(super) accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>,
    pub(super) accepted_backup_policies: BTreeSet<RedirectBackupPolicy>,
    pub(super) accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_operations: BTreeSet<RedirectOperationKind>,
    pub(super) required_relations: BTreeSet<RedirectCrossSlotRelation>,
    pub(super) min_presence_nonce_bytes: RedirectPresenceNonceLength,
    pub(super) max_presence_nonce_bytes: RedirectPresenceNonceLength,
    pub(super) inner_selection_posture: RedirectInnerSelectionPosture,
    pub(super) performs_irreversible_effect: bool,
    pub(super) finality_mode: RedirectFinalityMode,
    pub(super) crash_repetition_mode: RedirectCrashRepetitionMode,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) post_effect_refusal_possible: bool,
}

/// Two-arm outcome returned by [`RedirectMemberDeclaration::try_new`].
pub type RedirectMemberDeclarationReturn =
    Result<RedirectMemberDeclaration, RedirectDeclarationError>;
