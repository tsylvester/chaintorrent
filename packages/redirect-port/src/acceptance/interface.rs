//! Public types, closed root-form slot identifier, composite refusal details, and standalone acceptance signatures for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotForm, RedirectConsentSlotForm,
    RedirectCrashRepetitionMode, RedirectCrossSlotRelation, RedirectFinalityMode,
    RedirectIdentifier, RedirectInputSlotForms, RedirectMemberDeclaration, RedirectOperationKind,
    RedirectOutputSlotForms, RedirectPresenceNonceLength, RedirectScope, RedirectScopeForm,
    RedirectSnapshotLifecycleState, RedirectStagePlanParams, RedirectTargetBindingKind,
};

/// Zero-collaborator dependency slot for [`super::accept_redirect`], omitting production [`Default`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectAcceptanceDeps;

/// Borrowed member declaration, stage plan parameters, and optional execution idempotency scope for [`super::accept_redirect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectAcceptanceParams<'a> {
    /// Borrowed `compensable` redirect member declaration checked without cloning capability sets.
    pub declaration: &'a RedirectMemberDeclaration,
    /// Stage plan parameters governing operation, scope, backup policy, finality, wiring, and crash repetition.
    pub plan_params: RedirectStagePlanParams,
    /// Optional execution idempotency scope (`Some` for keyed DAG wiring or runtime receipt checks; `None` for unkeyed stage descriptors).
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
}

/// Direct two-arm acceptance outcome returning [`RedirectOutputSlotForms`] or [`RedirectCompositionRefusal`].
pub type RedirectAcceptanceReturn = Result<RedirectOutputSlotForms, RedirectCompositionRefusal>;

/// Function-pointer type matching [`super::accept_redirect`].
pub type RedirectAcceptanceFn = fn(
    &RedirectAcceptanceDeps,
    RedirectAcceptanceParams<'_>,
    RedirectInputSlotForms,
) -> RedirectAcceptanceReturn;

/// Closed identifier distinguishing present host-configuration Merkle root descriptor slots (`IC-05`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IC-06, BRANCH-ROOT-FORM-SLOT-ORDER-SPELLING-AND-TAG
/// // Contract: RedirectRootFormSlot::ALL orders AppliedConfig ahead of TargetDirectory with canonical spellings and nonzero ascending tags.
/// // Arrange: RedirectRootFormSlot::ALL.
/// // Act: inspect ordering, name(), and tag() on AppliedConfig and TargetDirectory.
/// // Assert: AppliedConfig precedes TargetDirectory with spellings "applied_config"/"target_directory" and tags 1_u8/2_u8.
/// use redirect_port::acceptance::RedirectRootFormSlot;
///
/// // Arrange
/// let all = RedirectRootFormSlot::ALL;
///
/// // Act
/// let names = [all[0].name(), all[1].name()];
/// let tags = [all[0].tag(), all[1].tag()];
///
/// // Assert
/// assert!(RedirectRootFormSlot::AppliedConfig < RedirectRootFormSlot::TargetDirectory);
/// assert_eq!(names, ["applied_config", "target_directory"]);
/// assert_eq!(tags, [1_u8, 2_u8]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RedirectRootFormSlot {
    /// Applied host configuration Merkle root descriptor (`"applied_config"`, tag `1_u8`).
    AppliedConfig,
    /// Committed project, workspace, proxy, or custom-registry directory root descriptor (`"target_directory"`, tag `2_u8`).
    TargetDirectory,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedScope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedScope {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Planned redirect scope absent from `accepted_scopes`.
    pub requested_scope: RedirectScope,
    /// Member declaration's admitted redirect scopes.
    pub accepted_scopes: BTreeSet<RedirectScope>,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedBackupPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedBackupPolicy {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Planned backup drift policy absent from `accepted_backup_policies`.
    pub requested_backup_policy: RedirectBackupPolicy,
    /// Member declaration's admitted backup drift policies.
    pub accepted_backup_policies: BTreeSet<RedirectBackupPolicy>,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedTargetBinding`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedTargetBinding {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Planned redirect scope carrying the unaccepted target binding.
    pub scope: RedirectScope,
    /// Input target binding kind absent from `accepted_target_bindings`.
    pub requested_target_binding: RedirectTargetBindingKind,
    /// Member declaration's admitted target binding kinds.
    pub accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedPrincipalForm`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedPrincipalForm {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Input control principal form absent from `accepted_principal_forms`.
    pub requested_principal_form: PrincipalIdFormDescriptor,
    /// Member declaration's admitted principal forms.
    pub accepted_principal_forms: BTreeSet<PrincipalIdFormDescriptor>,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedCommitmentScheme`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedCommitmentScheme {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Root descriptor slot carrying the unaccepted commitment scheme.
    pub slot: RedirectRootFormSlot,
    /// Input commitment scheme absent from `accepted_schemes`.
    pub requested_scheme: CommitmentSchemeId,
    /// Member declaration's admitted commitment schemes.
    pub accepted_schemes: BTreeSet<CommitmentSchemeId>,
}

/// Detail payload for [`RedirectCompositionRefusal::UnacceptedMerkleCodec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnacceptedMerkleCodec {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Root descriptor slot carrying the unaccepted Merkle codec.
    pub slot: RedirectRootFormSlot,
    /// Input Merkle codec absent from `accepted_codecs`.
    pub requested_codec: MerkleCodecKind,
    /// Member declaration's admitted Merkle codecs.
    pub accepted_codecs: BTreeSet<MerkleCodecKind>,
}

/// Detail payload for [`RedirectCompositionRefusal::ConsentFormOperationDisallowed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectConsentOperationMismatch {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Cross-slot relation violated (`RedirectCrossSlotRelation::ConsentSlotMatchesOperation`).
    pub relation: RedirectCrossSlotRelation,
    /// Planned redirect operation.
    pub operation: RedirectOperationKind,
    /// Incompatible consent slot form supplied in `payload.consent_nonce`.
    pub consent_form: RedirectConsentSlotForm,
}

/// Detail payload for [`RedirectCompositionRefusal::PresenceNonceBoundsExceeded`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectPresenceNonceBoundsMismatch {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Projected single-use form descriptor for the supplied presence-confirmation nonce.
    pub received_descriptor: SingleUseFormDescriptor,
    /// Projected secret custody class (`None` for public unscoped nonces).
    pub received_custody_class: Option<SecretCustodyClass>,
    /// Member declaration's inclusive minimum presence nonce byte length.
    pub declared_min_bytes: RedirectPresenceNonceLength,
    /// Member declaration's inclusive maximum presence nonce byte length.
    pub declared_max_bytes: RedirectPresenceNonceLength,
}

/// Detail payload for [`RedirectCompositionRefusal::UnexpectedPriorSnapshotOnApply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUnexpectedPriorSnapshot {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Cross-slot relation violated (`RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget`).
    pub relation: RedirectCrossSlotRelation,
    /// Planned redirect operation (`RedirectOperationKind::BackupAndApply`).
    pub operation: RedirectOperationKind,
    /// Unexpected prior backup-snapshot form supplied on forward apply.
    pub prior_snapshot: RedirectBackupSnapshotForm,
}

/// Detail payload for [`RedirectCompositionRefusal::PriorSnapshotScopeTargetMismatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectPriorSnapshotMismatch {
    /// Refusing package-manager redirect member identifier.
    pub member: RedirectIdentifier,
    /// Cross-slot relation violated (`RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget`).
    pub relation: RedirectCrossSlotRelation,
    /// Target scope form supplied in `payload.scope_target`.
    pub scope_target: RedirectScopeForm,
    /// Prior backup-snapshot form whose inherited fields disagree with `scope_target`.
    pub prior_snapshot: RedirectBackupSnapshotForm,
}

/// Pre-run and pre-decode composition refusal returned by [`super::accept_redirect`] (`IC-05`, `SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SI-07, IC-06, BRANCH-REFUSAL-MEMBER-DISPLAY-SOURCE-AND-SIZE
/// // Contract: RedirectCompositionRefusal exposes member(), secret-free Display, None Error::source, and size_of < 128 bytes.
/// // Arrange: a MissingCompensationWiring refusal for RedirectIdentifier::Npm.
/// // Act: inspect member(), Display, Error::source(), and size_of::<RedirectCompositionRefusal>().
/// // Assert: member is Npm, Display includes canonical spellings, Error::source() is None, and size_of < 128.
/// use std::error::Error;
/// use std::mem::size_of;
///
/// use redirect_port::acceptance::RedirectCompositionRefusal;
/// use redirect_port::declaration::{RedirectFinalityMode, RedirectIdentifier};
///
/// // Arrange
/// let refusal = RedirectCompositionRefusal::MissingCompensationWiring {
///     member: RedirectIdentifier::Npm,
///     finality_mode: RedirectFinalityMode::Compensable,
/// };
///
/// // Act
/// let member = refusal.member();
/// let rendered = refusal.to_string();
/// let source_is_none = refusal.source().is_none();
/// let byte_size = size_of::<RedirectCompositionRefusal>();
///
/// // Assert
/// assert_eq!(member, RedirectIdentifier::Npm);
/// assert!(rendered.contains("npm"));
/// assert!(rendered.contains("compensable"));
/// assert!(source_is_none);
/// assert!(byte_size < 128);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectCompositionRefusal {
    /// Planned finality mode disagrees with the member declaration's declared finality mode.
    FinalityModeMismatch {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Finality mode declared by the member.
        declared_finality: RedirectFinalityMode,
        /// Finality mode requested by stage plan parameters.
        requested_finality: RedirectFinalityMode,
    },
    /// `Compensable` redirect stage lacks wired compensating `CompensateRestore` saga hook.
    MissingCompensationWiring {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Declared finality mode requiring compensation wiring.
        finality_mode: RedirectFinalityMode,
    },
    /// `Compensable` redirect stage lacks wired `FinalizeRedirect` finalizer saga hook.
    MissingFinalizerWiring {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Declared finality mode requiring finalizer wiring.
        finality_mode: RedirectFinalityMode,
    },
    /// Member declares `MayRepeatAfterCrash` while stage plan parameters forbid post-crash repetition.
    CrashRepetitionDisallowed {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Declared crash-repetition posture.
        declared_mode: RedirectCrashRepetitionMode,
    },
    /// Supplied execution idempotency scope kind is not admitted for the planned redirect operation.
    DisallowedExecutionScope {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Planned redirect operation.
        operation: RedirectOperationKind,
        /// Incompatible execution idempotency scope kind.
        scope_kind: ExecutionIdempotencyScopeKind,
    },
    /// Input `scope_target` scope disagrees with `plan_params.scope`.
    ScopeTargetScopeMismatch {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Violated cross-slot relation (`ScopeTargetMatchesPlanParams`).
        relation: RedirectCrossSlotRelation,
        /// Scope declared in stage plan parameters.
        planned_scope: RedirectScope,
        /// Scope carried by `payload.scope_target.scoped_binding`.
        input_scope: RedirectScope,
    },
    /// Input `scope_target` backup policy disagrees with `plan_params.backup_policy`.
    ScopeTargetBackupPolicyMismatch {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Violated cross-slot relation (`ScopeTargetMatchesPlanParams`).
        relation: RedirectCrossSlotRelation,
        /// Backup policy declared in stage plan parameters.
        planned_backup_policy: RedirectBackupPolicy,
        /// Backup policy carried by `payload.scope_target`.
        input_backup_policy: RedirectBackupPolicy,
    },
    /// Restore or finalizer transition omitted its required `prior_snapshot` input slot descriptor.
    MissingPriorSnapshotForTransition {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Violated cross-slot relation (`PriorSnapshotMatchesScopeTarget`).
        relation: RedirectCrossSlotRelation,
        /// Restore or finalizer operation requiring a prior snapshot.
        operation: RedirectOperationKind,
    },
    /// Prior backup-snapshot lifecycle state is disallowed for the planned restore or finalizer operation.
    DisallowedPriorSnapshotLifecycle {
        /// Refusing package-manager redirect member identifier.
        member: RedirectIdentifier,
        /// Planned restore or finalizer operation.
        operation: RedirectOperationKind,
        /// Disallowed prior snapshot lifecycle state.
        lifecycle_state: RedirectSnapshotLifecycleState,
    },
    /// Requested redirect scope is absent from the member declaration's admitted scope set.
    UnacceptedScope(Box<RedirectUnacceptedScope>),
    /// Requested backup drift policy is absent from the member declaration's admitted policy set.
    UnacceptedBackupPolicy(Box<RedirectUnacceptedBackupPolicy>),
    /// Requested target binding kind is absent from the member declaration's admitted binding set.
    UnacceptedTargetBinding(Box<RedirectUnacceptedTargetBinding>),
    /// Requested control principal form is absent from the member declaration's admitted principal-form set.
    UnacceptedPrincipalForm(Box<RedirectUnacceptedPrincipalForm>),
    /// Root descriptor commitment scheme is absent from the member declaration's admitted scheme set.
    UnacceptedCommitmentScheme(Box<RedirectUnacceptedCommitmentScheme>),
    /// Root descriptor Merkle codec is absent from the member declaration's admitted codec set.
    UnacceptedMerkleCodec(Box<RedirectUnacceptedMerkleCodec>),
    /// Consent slot form is disallowed for the planned redirect operation.
    ConsentFormOperationDisallowed(Box<RedirectConsentOperationMismatch>),
    /// Presence-confirmation nonce byte length falls outside the member declaration's bounds.
    PresenceNonceBoundsExceeded(Box<RedirectPresenceNonceBoundsMismatch>),
    /// Forward `BackupAndApply` stage unexpectedly received a `prior_snapshot` descriptor.
    UnexpectedPriorSnapshotOnApply(Box<RedirectUnexpectedPriorSnapshot>),
    /// Prior backup-snapshot inherited fields disagree with `payload.scope_target`.
    PriorSnapshotScopeTargetMismatch(Box<RedirectPriorSnapshotMismatch>),
}
