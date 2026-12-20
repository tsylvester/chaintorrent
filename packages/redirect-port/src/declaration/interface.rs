//! Public bounds, domain-separation constants, closed unit identifiers, and re-exports for [`super`].

pub use super::interface_forms::{
    RedirectBackupSnapshotForm, RedirectConsentSlotForm, RedirectConsentSlotFormCheckReturn,
    RedirectConsentSlotFormReturn, RedirectInputSlotForms, RedirectInputSlotFormsReturn,
    RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectLoopbackPortReturn,
    RedirectMemberDeclaration, RedirectMemberDeclarationParams, RedirectMemberDeclarationReturn,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPassthroughCountReturn,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams,
    RedirectPresenceNonceLengthReturn, RedirectPresentRootForm, RedirectPresentRootFormReturn,
    RedirectScopeForm, RedirectScopedBindingForm, RedirectScopedBindingFormParams,
    RedirectScopedBindingFormReturn, RedirectStagePlanParams,
};
pub use super::interface_runtime::{
    RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParams,
    RedirectBackupSnapshotReceiptView, RedirectBackupSnapshotReceiptViewReturn,
    RedirectBackupSnapshotReturn, RedirectConsentInput, RedirectConsentReceiptReturn,
    RedirectDeclarationError, RedirectExecutionPayload, RedirectExecutionScopeCheckReturn,
    RedirectInput, RedirectInputFingerprintParams, RedirectInputFingerprintReturn,
    RedirectInputReceiptParams, RedirectInputReceiptReturn, RedirectInvocationEnvelope,
    RedirectOutput, RedirectOutputReceiptReturn, RedirectPriorBaselineReceiptReturn,
    RedirectPriorConfigBaseline, RedirectScopedBinding, RedirectScopedBindingReceiptReturn,
    RedirectValidatedInputView, RedirectValidatedOutputView,
};

/// Minimum unprivileged loopback TCP port admitted for package-manager redirects (`1_024_u16`, refusing `0` and privileged ports `1..=1_023`).
pub const MIN_REDIRECT_LOOPBACK_PORT: u16 = 1_024_u16;

/// Maximum unprivileged loopback TCP port admitted for package-manager redirects (`65_535_u16`).
pub const MAX_REDIRECT_LOOPBACK_PORT: u16 = u16::MAX;

/// Maximum count of preserved `@scope:registry` and private-registry passthrough rules per configuration snapshot (`256_u16`).
pub const MAX_PASSTHROUGH_SCOPE_COUNT: u16 = 256_u16;

/// Minimum byte width of a `PresenceConfirmationNonce` token (`16`, `128`-bit guessing resistance).
pub const MIN_PRESENCE_CONFIRMATION_NONCE_BYTES: usize = 16;

/// Maximum byte width of a `PresenceConfirmationNonce` token (`128`).
pub const MAX_PRESENCE_CONFIRMATION_NONCE_BYTES: usize = 128;

/// `NIST SP 800-185` `KMAC256` customization string isolating single-use presence-confirmation nonce digests (`38` bytes).
pub const REDIRECT_PRESENCE_NONCE_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.redirect-port.presence.v1";

/// `NIST SP 800-185` `KMAC256` customization string isolating `redirect-port` stage `InputFingerprint` digests (`35` bytes).
pub const REDIRECT_INPUT_FINGERPRINT_CUSTOMIZATION: &[u8] = b"chaintorrent.redirect-port.input.v1";

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-name, unknown-tag, and empty-set refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectDeclarationDomain {
    /// The [`RedirectDeclarationDomain`] identifier domain itself (`"domain"`, tag `1`).
    Domain,
    /// The [`RedirectIdentifier`] member domain (`"member_identifier"`, tag `2`).
    MemberIdentifier,
    /// The [`RedirectScope`] scope domain (`"redirect_scope"`, tag `3`).
    RedirectScope,
    /// The [`RedirectBackupPolicy`] policy domain (`"backup_policy"`, tag `4`).
    BackupPolicy,
    /// The [`RedirectBackupBaselineState`] baseline-state domain (`"backup_baseline_state"`, tag `5`).
    BackupBaselineState,
    /// The [`RedirectSnapshotLifecycleState`] snapshot-lifecycle domain (`"snapshot_lifecycle_state"`, tag `6`).
    SnapshotLifecycleState,
    /// The [`RedirectOperationKind`] operation-kind domain (`"operation_kind"`, tag `7`).
    OperationKind,
    /// The [`RedirectFinalityMode`] finality-mode domain (`"finality_mode"`, tag `8`).
    FinalityMode,
    /// The [`RedirectCrashRepetitionMode`] crash-repetition domain (`"crash_repetition_mode"`, tag `9`).
    CrashRepetitionMode,
    /// The [`RedirectTargetBindingKind`] target-binding domain (`"target_binding_kind"`, tag `10`).
    TargetBindingKind,
    /// The [`RedirectInputSlot`] input-slot domain (`"input_slot"`, tag `11`).
    InputSlot,
    /// The [`RedirectSnapshotInheritedField`] snapshot-inherited-field domain (`"snapshot_inherited_field"`, tag `12`).
    SnapshotInheritedField,
    /// The [`RedirectCrossSlotRelation`] cross-slot-relation domain (`"cross_slot_relation"`, tag `13`).
    CrossSlotRelation,
    /// The [`RedirectInnerSelectionPosture`] inner-selection-posture domain (`"inner_selection_posture"`, tag `14`).
    InnerSelectionPosture,
    /// The [`protocol_products::deployment_identity::PrincipalIdFormDescriptor`] domain (`"principal_form"`, tag `15`).
    PrincipalForm,
    /// The [`protocol_products::merkle_commitment::CommitmentSchemeId`] domain (`"commitment_scheme"`, tag `16`).
    CommitmentScheme,
    /// The [`protocol_products::merkle_commitment::MerkleCodecKind`] domain (`"merkle_codec"`, tag `17`).
    MerkleCodec,
}

/// Two-arm boundary admission outcome for [`RedirectDeclarationDomain`].
pub type RedirectDeclarationDomainReturn =
    Result<RedirectDeclarationDomain, RedirectDeclarationError>;

/// Closed package-manager redirect member identifier (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-TAG, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-TAG
/// // Contract: RedirectIdentifier maps Npm to ("npm", 1_u8), round-trips from_name/from_tag, and refuses unknown names and tag 0.
/// // Arrange: RedirectIdentifier::Npm, unknown member name "yarn", and reserved tag 0_u8.
/// // Act: inspect name() and tag(), admit "npm" and 1_u8, and attempt admission of "yarn" and 0_u8.
/// // Assert: "npm" and 1_u8 admit Npm while "yarn" and 0_u8 return UnknownIdentifierName and UnknownIdentifierTag under MemberIdentifier.
/// use redirect_port::declaration::{
///     RedirectDeclarationDomain, RedirectDeclarationError, RedirectIdentifier,
/// };
///
/// // Arrange
/// let npm = RedirectIdentifier::Npm;
///
/// // Act
/// let spelling = npm.name();
/// let tag = npm.tag();
/// let by_name = RedirectIdentifier::from_name(spelling)?;
/// let by_tag = RedirectIdentifier::from_tag(tag)?;
/// let bad_name = RedirectIdentifier::from_name("yarn");
/// let bad_tag = RedirectIdentifier::from_tag(0_u8);
///
/// // Assert
/// assert_eq!(spelling, "npm");
/// assert_eq!(tag, 1_u8);
/// assert_eq!(by_name, RedirectIdentifier::Npm);
/// assert_eq!(by_tag, RedirectIdentifier::Npm);
/// assert_eq!(
///     bad_name,
///     Err(RedirectDeclarationError::UnknownIdentifierName {
///         domain: RedirectDeclarationDomain::MemberIdentifier,
///         unrecognized_name: "yarn".to_owned(),
///     })
/// );
/// assert_eq!(
///     bad_tag,
///     Err(RedirectDeclarationError::UnknownIdentifierTag {
///         domain: RedirectDeclarationDomain::MemberIdentifier,
///         tag: 0_u8,
///     })
/// );
/// # Ok::<(), RedirectDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectIdentifier {
    /// Node.js `npm` configuration redirect member (`"npm"`, tag `1`).
    Npm,
}

/// Two-arm boundary admission outcome for [`RedirectIdentifier`].
pub type RedirectIdentifierReturn = Result<RedirectIdentifier, RedirectDeclarationError>;

/// Closed package-manager redirect scope classifying user, project, workspace, proxy, and custom-registry targets (`SI-07`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, BRANCH-SCOPE-USER-TARGET-BINDING, BRANCH-SCOPE-DIRECTORY-REQUIRED-TARGET-BINDING, BRANCH-SCOPE-FLEXIBLE-TARGET-BINDING
/// // Contract: RedirectScope enforces directory-root requirements and admitted RedirectTargetBindingKind pairings across all five scopes.
/// // Arrange: User, Project, and CustomRegistry scopes with both RedirectTargetBindingKind variants.
/// // Act: evaluate requires_directory_root and admits_target_binding_kind on each scope.
/// // Assert: User admits UserConfig only, Project requires DirectoryRootCommitted only, and CustomRegistry admits both.
/// use redirect_port::declaration::{RedirectScope, RedirectTargetBindingKind};
///
/// // Arrange
/// let user = RedirectScope::User;
/// let project = RedirectScope::Project;
/// let custom = RedirectScope::CustomRegistry;
///
/// // Act
/// let user_pair = (
///     user.requires_directory_root(),
///     user.admits_target_binding_kind(RedirectTargetBindingKind::UserConfig),
///     user.admits_target_binding_kind(RedirectTargetBindingKind::DirectoryRootCommitted),
/// );
/// let project_pair = (
///     project.requires_directory_root(),
///     project.admits_target_binding_kind(RedirectTargetBindingKind::UserConfig),
///     project.admits_target_binding_kind(RedirectTargetBindingKind::DirectoryRootCommitted),
/// );
/// let custom_pair = (
///     custom.requires_directory_root(),
///     custom.admits_target_binding_kind(RedirectTargetBindingKind::UserConfig),
///     custom.admits_target_binding_kind(RedirectTargetBindingKind::DirectoryRootCommitted),
/// );
///
/// // Assert
/// assert_eq!(user_pair, (false, true, false));
/// assert_eq!(project_pair, (true, false, true));
/// assert_eq!(custom_pair, (false, true, true));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectScope {
    /// User-level package-manager configuration (`"user"`, tag `1`).
    User,
    /// Project-directory package-manager configuration (`"project"`, tag `2`).
    Project,
    /// Workspace-directory package-manager configuration (`"workspace"`, tag `3`).
    Workspace,
    /// Proxy-configured package-manager environment (`"proxy"`, tag `4`).
    Proxy,
    /// Pre-existing custom-registry package-manager configuration (`"custom-registry"`, tag `5`).
    CustomRegistry,
}

/// Two-arm boundary admission outcome for [`RedirectScope`].
pub type RedirectScopeReturn = Result<RedirectScope, RedirectDeclarationError>;

/// Closed backup-snapshot drift policy distinguishing fail-closed transitions from forced snapshot restoration (`SI-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectBackupPolicy {
    /// Fail closed whenever host configuration drifts from the recorded snapshot commitment (`"fail_closed_on_config_drift"`, tag `1`).
    FailClosedOnConfigDrift,
    /// Force restoration from the recorded pre-mutation backup snapshot during repair or crash rollback (`"force_restore_from_snapshot_on_drift"`, tag `2`).
    ForceRestoreFromSnapshotOnDrift,
}

/// Two-arm boundary admission outcome for [`RedirectBackupPolicy`].
pub type RedirectBackupPolicyReturn = Result<RedirectBackupPolicy, RedirectDeclarationError>;

/// Closed classification recording whether a host package-manager configuration file existed prior to redirect (`SI-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectBackupBaselineState {
    /// No package-manager configuration file existed prior to redirect (`"prior_absent"`, tag `1`).
    PriorAbsent,
    /// A package-manager configuration file existed prior to redirect (`"prior_present"`, tag `2`).
    PriorPresent,
}

/// Two-arm boundary admission outcome for [`RedirectBackupBaselineState`].
pub type RedirectBackupBaselineStateReturn =
    Result<RedirectBackupBaselineState, RedirectDeclarationError>;

/// Closed `compensable` saga lifecycle state recorded on a [`RedirectBackupSnapshotForm`] and [`RedirectBackupSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectSnapshotLifecycleState {
    /// Backup recorded and redirect provisionally applied pending finalization (`"provisional_applied"`, tag `1`).
    ProvisionalApplied,
    /// Compensating or uninstall restoration completed (`"compensated_restored"`, tag `2`).
    CompensatedRestored,
    /// Redirect finalized active after saga refusal window closed (`"finalized_active"`, tag `3`).
    FinalizedActive,
}

/// Two-arm boundary admission outcome for [`RedirectSnapshotLifecycleState`].
pub type RedirectSnapshotLifecycleStateReturn =
    Result<RedirectSnapshotLifecycleState, RedirectDeclarationError>;

/// Closed cohesive operation identifier across `redirect-port` apply, compensating restore, and finalizer transitions (`IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-06, BRANCH-OPERATION-EXECUTION-SCOPE-ADMITTED, BRANCH-OPERATION-EXECUTION-SCOPE-REFUSED, BRANCH-OPERATION-EMITTED-LIFECYCLE-STATE
/// // Contract: RedirectOperationKind admits compatible ExecutionIdempotencyScopeKind scopes, refuses incompatible ones, and maps to its emitted RedirectSnapshotLifecycleState.
/// // Arrange: BackupAndApply, CompensateRestore, and FinalizeRedirect alongside ExecutionIdempotencyScopeKind variants.
/// // Act: evaluate admits_execution_scope and emitted_lifecycle_state on each operation.
/// // Assert: StageExecution is admitted on BackupAndApply and refused on FinalizeRedirect, while emitted states match ProvisionalApplied, CompensatedRestored, and FinalizedActive.
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use redirect_port::declaration::{RedirectOperationKind, RedirectSnapshotLifecycleState};
///
/// // Arrange
/// let apply = RedirectOperationKind::BackupAndApply;
/// let restore = RedirectOperationKind::CompensateRestore;
/// let finalize = RedirectOperationKind::FinalizeRedirect;
///
/// // Act
/// let apply_stage = apply.admits_execution_scope(ExecutionIdempotencyScopeKind::StageExecution);
/// let finalize_stage = finalize.admits_execution_scope(ExecutionIdempotencyScopeKind::StageExecution);
/// let states = (
///     apply.emitted_lifecycle_state(),
///     restore.emitted_lifecycle_state(),
///     finalize.emitted_lifecycle_state(),
/// );
///
/// // Assert
/// assert!(apply_stage);
/// assert!(!finalize_stage);
/// assert_eq!(
///     states,
///     (
///         RedirectSnapshotLifecycleState::ProvisionalApplied,
///         RedirectSnapshotLifecycleState::CompensatedRestored,
///         RedirectSnapshotLifecycleState::FinalizedActive,
///     )
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectOperationKind {
    /// Capture pre-mutation backup snapshot and apply loopback registry redirect (`"backup_and_apply"`, tag `1`).
    BackupAndApply,
    /// Restore prior package-manager configuration from recorded backup snapshot (`"compensate_restore"`, tag `2`).
    CompensateRestore,
    /// Finalize provisional redirect as active after saga completion (`"finalize_redirect"`, tag `3`).
    FinalizeRedirect,
}

/// Two-arm boundary admission outcome for [`RedirectOperationKind`].
pub type RedirectOperationKindReturn = Result<RedirectOperationKind, RedirectDeclarationError>;

/// Closed irreversible-effect finality mode declared by stage plans and member declarations (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectFinalityMode {
    /// Provisional effect paired with idempotent compensating restore and finalizer (`"compensable"`, tag `1`).
    Compensable,
    /// Resumable effect lacking mandatory compensation and finalizer (`"resumable"`, tag `2`).
    Resumable,
    /// Terminal non-compensable effect (`"terminal"`, tag `3`).
    Terminal,
}

/// Two-arm boundary admission outcome for [`RedirectFinalityMode`].
pub type RedirectFinalityModeReturn = Result<RedirectFinalityMode, RedirectDeclarationError>;

/// Closed crash-repetition behavior declared by a redirect member (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectCrashRepetitionMode {
    /// Deduplicated by recorded idempotency key and snapshot identity across crashes (`"idempotent_by_recorded_identity"`, tag `1`).
    IdempotentByRecordedIdentity,
    /// May repeat after crash without recorded-identity deduplication (`"may_repeat_after_crash"`, tag `2`).
    MayRepeatAfterCrash,
}

/// Two-arm boundary admission outcome for [`RedirectCrashRepetitionMode`].
pub type RedirectCrashRepetitionModeReturn =
    Result<RedirectCrashRepetitionMode, RedirectDeclarationError>;

/// Closed target-binding classification separating user-level configs from directory-root-committed configs (`SI-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectTargetBindingKind {
    /// User-level configuration carrying no directory-root commitment (`"user_config"`, tag `1`).
    UserConfig,
    /// Project or workspace configuration carrying a committed directory root (`"directory_root_committed"`, tag `2`).
    DirectoryRootCommitted,
}

/// Two-arm boundary admission outcome for [`RedirectTargetBindingKind`].
pub type RedirectTargetBindingKindReturn =
    Result<RedirectTargetBindingKind, RedirectDeclarationError>;

/// Closed named input slot identifier for `redirect-port` stage inputs and output inheritance (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectInputSlot {
    /// Target scope, binding, backup policy, principal, and root-form slot (`"scope_target"`, tag `1`).
    ScopeTarget,
    /// Single-use presence-confirmation or saga-governed consent slot (`"consent_nonce"`, tag `2`).
    ConsentNonce,
    /// Prior backup-snapshot slot required on restore and finalize transitions (`"prior_snapshot"`, tag `3`).
    PriorSnapshot,
}

/// Two-arm boundary admission outcome for [`RedirectInputSlot`].
pub type RedirectInputSlotReturn = Result<RedirectInputSlot, RedirectDeclarationError>;

/// Closed identifier naming every field on [`RedirectBackupSnapshotForm`] inherited from an input slot (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectSnapshotInheritedField {
    /// Package-manager member identifier (`"member"`, tag `1`).
    Member,
    /// Redirect scope (`"scope"`, tag `2`).
    Scope,
    /// Target binding kind and optional directory-root form (`"target_binding"`, tag `3`).
    TargetBinding,
    /// Backup drift policy (`"backup_policy"`, tag `4`).
    BackupPolicy,
    /// Authorizing principal form descriptor (`"principal_form"`, tag `5`).
    PrincipalForm,
    /// Present host configuration Merkle root form (`"config_root_form"`, tag `6`).
    ConfigRootForm,
}

/// Two-arm boundary admission outcome for [`RedirectSnapshotInheritedField`].
pub type RedirectSnapshotInheritedFieldReturn =
    Result<RedirectSnapshotInheritedField, RedirectDeclarationError>;

/// Closed cross-slot relation identifier required across every `redirect-port` member declaration (`IC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectCrossSlotRelation {
    /// Input scope target agrees with stage plan scope, backup policy, and loopback port (`"scope_target_matches_plan_params"`, tag `1`).
    ScopeTargetMatchesPlanParams,
    /// Consent slot form agrees with the requested redirect operation (`"consent_slot_matches_operation"`, tag `2`).
    ConsentSlotMatchesOperation,
    /// Prior snapshot matches the input scope target and lifecycle preconditions (`"prior_snapshot_matches_scope_target"`, tag `3`).
    PriorSnapshotMatchesScopeTarget,
}

/// Two-arm boundary admission outcome for [`RedirectCrossSlotRelation`].
pub type RedirectCrossSlotRelationReturn =
    Result<RedirectCrossSlotRelation, RedirectDeclarationError>;

/// Closed inner-family selection posture declaring zero nested inner family selections on `redirect-port` members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectInnerSelectionPosture {
    /// Member performs zero inner family selections (`"none"`, tag `1`).
    None,
}

/// Two-arm boundary admission outcome for [`RedirectInnerSelectionPosture`].
pub type RedirectInnerSelectionPostureReturn =
    Result<RedirectInnerSelectionPosture, RedirectDeclarationError>;
