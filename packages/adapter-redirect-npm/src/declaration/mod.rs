//! Static `RedirectMemberDeclaration` for `RedirectIdentifier::Npm` (`Compensable` finality, `RedirectInnerSelectionPosture::None`, cohesive `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect`) over [`crate::settings`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`redirect_port::declaration`].
//!
//! This folder of `adapter-redirect-npm` owns the pre-fold static member declaration for `RedirectIdentifier::Npm`, projecting both the adapter's full protocol capability surface and any operator-narrowed `NpmRedirectSettings` from [`crate::settings`] into a validated `RedirectMemberDeclaration` from [`redirect_port::declaration`] with zero host filesystem access, zero OS handles, zero hidden production defaults, and zero fallible-unwrap panics.
//! Because `.npmrc` configuration mutation is an irreversible host-level side effect requiring pre-mutation backup and exact restoration (`SI-07`, `IC-06`), the declaration fixes `performs_irreversible_effect == true`, `RedirectFinalityMode::Compensable`, `RedirectCrashRepetitionMode::IdempotentByRecordedIdentity`, complete cohesive coverage across `BackupAndApply`, `CompensateRestore`, and `FinalizeRedirect`, complete `RedirectCrossSlotRelation::ALL` enforcement, and `RedirectInnerSelectionPosture::None` (with `filesystem-port` and `idempotency-store-port` injected directly as process-boundary collaborators into the adapter rather than plan-selected inner family transforms).
//!
//! Requirements:
//! - `SI-07`
//! - `IC-06`
//!
//! Architectural surface and owned items:
//! - Protocol-fixed `RedirectIdentifier::Npm` declaration constants:
//!   - `NPM_REDIRECT_IDENTIFIER` (`RedirectIdentifier::Npm`): closed family member identifier owned by `adapter-redirect-npm`.
//!   - `NPM_REDIRECT_FINALITY_MODE` (`RedirectFinalityMode::Compensable`): requires both idempotent compensating restore and idempotent saga finalization so every applied `.npmrc` redirect is reversible.
//!   - `NPM_REDIRECT_CRASH_REPETITION_MODE` (`RedirectCrashRepetitionMode::IdempotentByRecordedIdentity`): repeats under the same `ExecutionStageIdempotencyKey` and `InputFingerprint` from [`boundary_wrappers::idempotency_primitives`] replay or reconcile without duplicating backups or corrupting `.npmrc`.
//!   - `NPM_REDIRECT_INNER_SELECTION_POSTURE` (`RedirectInnerSelectionPosture::None`): declares zero plan-selected inner family transforms; OS filesystem and idempotency-store ports are injected directly as adapter collaborators.
//!   - `NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES` (`MIN_PRESENCE_CONFIRMATION_NONCE_BYTES`, `16_usize`) and `NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES` (`MAX_PRESENCE_CONFIRMATION_NONCE_BYTES`, `128_usize`): bounds for `PublicSingleUseMaterialKind::PresenceConfirmationNonce` tokens from [`boundary_wrappers::single_use_wrapper`], excluding secret-backed `SecretFormDescriptor` variants from [`boundary_wrappers::secret_wrapper`].
//!   - `NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT` (`true`), `NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL` (`true`), and `NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE` (`true`): declares irreversible host-configuration custody, post-admission drift or permission refusals, and post-effect observation failure propagation.
//! - Fallible declaration and boundary-predicate functions (returning typed `Result` values with zero panics and zero `.unwrap()`/`.expect()`):
//!   - `npm_redirect_member_declaration() -> RedirectMemberDeclarationReturn` (`Result<RedirectMemberDeclaration, RedirectDeclarationError>`):
//!     Constructs the static full-capability `RedirectMemberDeclaration` for `RedirectIdentifier::Npm` admitting `RedirectScope::ALL` (`User`, `Project`, `Workspace`, `Proxy`, `CustomRegistry`), `RedirectTargetBindingKind::ALL` (`UserConfig`, `DirectoryRootCommitted`), `RedirectBackupPolicy::ALL` (`FailClosedOnConfigDrift`, `ForceRestoreFromSnapshotOnDrift`), `PrincipalIdFormDescriptor::ALL` (`EvmBytes20` for Stage-1 `Base` and `ProtocolBytes64` for Stage-2 `Chain_PQ` from [`protocol_products::deployment_identity`]), `CommitmentSchemeId::ALL` and `MerkleCodecKind::ALL` from [`protocol_products::merkle_commitment`], cohesive `RedirectOperationKind::ALL`, complete `RedirectCrossSlotRelation::ALL`, and `NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES..=NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES` presence-nonce bounds via `RedirectPresenceNonceLength::try_new` and `RedirectMemberDeclaration::try_new` from [`redirect_port::declaration`].
//!     Rationale: admitting both `PrincipalIdFormDescriptor` variants and both `CommitmentSchemeId` and `MerkleCodecKind` variants keeps the npm redirect adapter usable unchanged across Stage-1 `Base` and Stage-2 `Chain_PQ` compositions.
//!   - `npm_redirect_member_declaration_for_settings(settings: &NpmRedirectSettings) -> RedirectMemberDeclarationReturn`:
//!     Projects a pre-fold validated `&NpmRedirectSettings` from [`crate::settings`] onto the static `RedirectIdentifier::Npm` declaration by restricting `accepted_scopes` to `settings.target_bounds().allowed_scopes()`, `accepted_target_bindings` to `settings.target_bounds().allowed_target_bindings()`, and `accepted_backup_policies` to `settings.backup_and_passthrough().allowed_backup_policies()` while keeping all protocol-fixed fields identical to `npm_redirect_member_declaration()`, delegating invariant enforcement to `RedirectMemberDeclaration::try_new`.
//!     Rationale: projecting validated `NpmRedirectSettings` into the pre-fold `RedirectMemberDeclaration` allows `plan-orchestrator` to refuse disallowed scopes, target bindings, or backup policies during the DAG fold before adapter construction.
//!   - `npm_redirect_admits_single_use_presence_form(form: SingleUseFormDescriptor) -> RedirectPresenceNonceLengthReturn`:
//!     Delegates `SingleUseFormDescriptor` admission from [`boundary_wrappers::single_use_wrapper`] to `RedirectPresenceNonceLength::from_single_use_form` from [`redirect_port::declaration`], admitting only `PublicSingleUseMaterialKind::PresenceConfirmationNonce` within `16..=128` bytes and refusing secret-backed `SecretFormDescriptor` variants from [`boundary_wrappers::secret_wrapper`] or other public single-use kinds fail-closed.
//!   - `npm_redirect_admits_execution_scope(operation: RedirectOperationKind, scope_kind: ExecutionIdempotencyScopeKind) -> bool`:
//!     Delegates `(operation, scope_kind)` validation over `RedirectOperationKind` ([`redirect_port::declaration`]) and `ExecutionIdempotencyScopeKind` ([`boundary_wrappers::idempotency_primitives`]) to `RedirectOperationKind::admits_execution_scope`.
//! - Test-support surface:
//!   - Owns no new concrete struct types beyond the imported [`redirect_port::declaration`] and [`crate::settings`] types, so tests consume builders directly from their owning modules (`redirect_port::declaration`, `crate::settings`, `boundary_wrappers::single_use_wrapper`, and `boundary_wrappers::idempotency_primitives`) without duplicating foreign builders.
//!
//! Branches (`npm_redirect_member_declaration`):
//! - `BRANCH-NPM-DECL-STATIC-VALID`: Condition: `npm_redirect_member_declaration()` is called with the module's protocol-fixed constants and full closed sets from [`redirect_port::declaration`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!   Decision: constructs `min_presence_nonce_bytes` (`16`) and `max_presence_nonce_bytes` (`128`) via `RedirectPresenceNonceLength::try_new` and constructs the `Compensable`, `RedirectInnerSelectionPosture::None` `RedirectMemberDeclaration` for `RedirectIdentifier::Npm` via `RedirectMemberDeclaration::try_new`.
//!   Dependency: `RedirectPresenceNonceLength::try_new` and `RedirectMemberDeclaration::try_new` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(RedirectMemberDeclaration)` carrying `RedirectIdentifier::Npm`, `RedirectFinalityMode::Compensable`, `RedirectCrashRepetitionMode::IdempotentByRecordedIdentity`, `RedirectInnerSelectionPosture::None`, `performs_irreversible_effect == true`, `can_raise_post_admission_refusal == true`, `post_effect_refusal_possible == true`, and complete closed sets across scopes, target bindings, backup policies, principal forms, commitment schemes, Merkle codecs, cohesive operations, and cross-slot relations.
//!
//! Branches (`npm_redirect_member_declaration_for_settings`):
//! - `BRANCH-NPM-DECL-FOR-SETTINGS-PROJECTS-BOUNDS`: Condition: `npm_redirect_member_declaration_for_settings(settings)` is called with a pre-fold validated `&NpmRedirectSettings` from [`crate::settings`].
//!   Decision: copies `settings.target_bounds().allowed_scopes()`, `settings.target_bounds().allowed_target_bindings()`, and `settings.backup_and_passthrough().allowed_backup_policies()` onto the static `RedirectIdentifier::Npm` declaration fields, constructs presence-nonce bounds via `RedirectPresenceNonceLength::try_new`, and delegates validation to `RedirectMemberDeclaration::try_new`.
//!   Dependency: `NpmRedirectSettings::target_bounds`, `NpmRedirectSettings::backup_and_passthrough` from [`crate::settings`], and `RedirectPresenceNonceLength::try_new`, `RedirectMemberDeclaration::try_new` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(RedirectMemberDeclaration)` whose accepted scopes, target bindings, and backup policies equal the validated settings subsets exactly, or propagates `Err(RedirectDeclarationError)` unchanged if `RedirectMemberDeclaration::try_new` refuses an invariant.
//!
//! Branches (`npm_redirect_admits_single_use_presence_form`):
//! - `BRANCH-NPM-DECL-PRESENCE-FORM-ADMITTED`: Condition: `form` is `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce, declared_byte_length }` with `declared_byte_length` in `NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES..=NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES` (`16..=128`).
//!   Decision: delegates descriptor and bound admission to `RedirectPresenceNonceLength::from_single_use_form`.
//!   Dependency: `RedirectPresenceNonceLength::from_single_use_form` from [`redirect_port::declaration`].
//!   Outcome: returns `Ok(RedirectPresenceNonceLength)` whose `get()` equals `declared_byte_length`.
//! - `BRANCH-NPM-DECL-PRESENCE-FORM-REFUSED`: Condition: `form` is a secret-backed `SingleUseFormDescriptor` (`Unscoped`, `AssetScoped`, `EntitlementScoped` carrying `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]), a non-presence `PublicSingleUseMaterialKind`, or a `PresenceConfirmationNonce` with `declared_byte_length < 16` or `declared_byte_length > 128`.
//!   Decision: delegates descriptor and bound admission to `RedirectPresenceNonceLength::from_single_use_form` and propagates its typed refusal unchanged.
//!   Dependency: `RedirectPresenceNonceLength::from_single_use_form` from [`redirect_port::declaration`].
//!   Outcome: returns `Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor { actual_descriptor: form })` or `Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds { declared_byte_length, min_bytes: NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES, max_bytes: NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES })`.
//!
//! Branches (`npm_redirect_admits_execution_scope`):
//! - `BRANCH-NPM-DECL-EXECUTION-SCOPE-ADMITTED`: Condition: `(operation, scope_kind)` is `(BackupAndApply, StageExecution | InnerFamilyCall)`, `(CompensateRestore, SagaCompensation | StageExecution | InnerFamilyCall)`, or `(FinalizeRedirect, SagaFinalizer | InnerFamilyCall)`.
//!   Decision: delegates execution-idempotency scope validation to `RedirectOperationKind::admits_execution_scope`.
//!   Dependency: `RedirectOperationKind::admits_execution_scope` from [`redirect_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-NPM-DECL-EXECUTION-SCOPE-REFUSED`: Condition: `(operation, scope_kind)` is `(BackupAndApply, SagaCompensation | SagaFinalizer)`, `(CompensateRestore, SagaFinalizer)`, or `(FinalizeRedirect, StageExecution | SagaCompensation)`.
//!   Decision: delegates execution-idempotency scope validation to `RedirectOperationKind::admits_execution_scope`.
//!   Dependency: `RedirectOperationKind::admits_execution_scope` from [`redirect_port::declaration`].
//!   Outcome: returns `false`.

mod interface;

#[cfg(test)]
mod test;

pub use interface::{
    NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL, NPM_REDIRECT_CRASH_REPETITION_MODE,
    NPM_REDIRECT_FINALITY_MODE, NPM_REDIRECT_IDENTIFIER, NPM_REDIRECT_INNER_SELECTION_POSTURE,
    NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES, NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
    NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT, NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE,
};

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use redirect_port::declaration::{
    RedirectBackupPolicy, RedirectCrossSlotRelation, RedirectMemberDeclaration,
    RedirectMemberDeclarationParams, RedirectMemberDeclarationReturn, RedirectOperationKind,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams,
    RedirectPresenceNonceLengthReturn, RedirectScope, RedirectTargetBindingKind,
};

use crate::settings::NpmRedirectSettings;

fn build_npm_member_declaration(
    accepted_scopes: BTreeSet<RedirectScope>,
    accepted_target_bindings: BTreeSet<RedirectTargetBindingKind>,
    accepted_backup_policies: BTreeSet<RedirectBackupPolicy>,
) -> RedirectMemberDeclarationReturn {
    let min_presence_nonce_bytes =
        RedirectPresenceNonceLength::try_new(RedirectPresenceNonceLengthParams {
            declared_byte_length: NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
        })?;
    let max_presence_nonce_bytes =
        RedirectPresenceNonceLength::try_new(RedirectPresenceNonceLengthParams {
            declared_byte_length: NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES,
        })?;
    RedirectMemberDeclaration::try_new(RedirectMemberDeclarationParams {
        identifier: NPM_REDIRECT_IDENTIFIER,
        accepted_scopes,
        accepted_target_bindings,
        accepted_backup_policies,
        accepted_principal_forms: PrincipalIdFormDescriptor::ALL.into_iter().collect(),
        accepted_commitment_schemes: CommitmentSchemeId::ALL.into_iter().collect(),
        accepted_merkle_codecs: MerkleCodecKind::ALL.into_iter().collect(),
        accepted_operations: RedirectOperationKind::ALL.into_iter().collect(),
        required_relations: RedirectCrossSlotRelation::ALL.into_iter().collect(),
        min_presence_nonce_bytes,
        max_presence_nonce_bytes,
        inner_selection_posture: NPM_REDIRECT_INNER_SELECTION_POSTURE,
        performs_irreversible_effect: NPM_REDIRECT_PERFORMS_IRREVERSIBLE_EFFECT,
        finality_mode: NPM_REDIRECT_FINALITY_MODE,
        crash_repetition_mode: NPM_REDIRECT_CRASH_REPETITION_MODE,
        can_raise_post_admission_refusal: NPM_REDIRECT_CAN_RAISE_POST_ADMISSION_REFUSAL,
        post_effect_refusal_possible: NPM_REDIRECT_POST_EFFECT_REFUSAL_POSSIBLE,
    })
}

/// Constructs the static full-capability [`RedirectMemberDeclaration`] for [`redirect_port::declaration::RedirectIdentifier::Npm`] across Stage-1 `Base` and Stage-2 `Chain_PQ` (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-NPM-DECL-STATIC-VALID
/// // Contract: npm_redirect_member_declaration returns the full-capability Compensable declaration for RedirectIdentifier::Npm.
/// // Arrange: no runtime state or host filesystem access.
/// // Act: invoke npm_redirect_member_declaration().
/// // Assert: declaration carries Npm, Compensable finality, None inner posture, and 16..=128 byte nonce bounds.
/// use adapter_redirect_npm::declaration::{
///     NPM_REDIRECT_FINALITY_MODE, NPM_REDIRECT_IDENTIFIER, NPM_REDIRECT_INNER_SELECTION_POSTURE,
///     NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES, NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES,
///     npm_redirect_member_declaration,
/// };
/// use redirect_port::declaration::RedirectDeclarationError;
///
/// // Arrange
/// let expected_id = NPM_REDIRECT_IDENTIFIER;
///
/// // Act
/// let declaration = npm_redirect_member_declaration()?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), expected_id);
/// assert_eq!(declaration.finality_mode(), NPM_REDIRECT_FINALITY_MODE);
/// assert_eq!(
///     declaration.inner_selection_posture(),
///     NPM_REDIRECT_INNER_SELECTION_POSTURE
/// );
/// assert_eq!(
///     declaration.min_presence_nonce_bytes().get(),
///     NPM_REDIRECT_MIN_PRESENCE_NONCE_BYTES
/// );
/// assert_eq!(
///     declaration.max_presence_nonce_bytes().get(),
///     NPM_REDIRECT_MAX_PRESENCE_NONCE_BYTES
/// );
/// # Ok::<(), RedirectDeclarationError>(())
/// ```
pub fn npm_redirect_member_declaration() -> RedirectMemberDeclarationReturn {
    build_npm_member_declaration(
        RedirectScope::ALL.into_iter().collect(),
        RedirectTargetBindingKind::ALL.into_iter().collect(),
        RedirectBackupPolicy::ALL.into_iter().collect(),
    )
}

/// Projects a pre-fold validated [`NpmRedirectSettings`] onto the static [`redirect_port::declaration::RedirectIdentifier::Npm`] declaration (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-NPM-DECL-FOR-SETTINGS-PROJECTS-BOUNDS
/// // Contract: npm_redirect_member_declaration_for_settings narrows accepted scopes, target bindings, and backup policies to the validated settings subsets.
/// // Arrange: a validated v1 NpmRedirectSettings admitting only Project scope, DirectoryRootCommitted binding, and FailClosedOnConfigDrift policy.
/// // Act: project the settings into a RedirectMemberDeclaration via npm_redirect_member_declaration_for_settings.
/// // Assert: projected declaration accepts only Project, DirectoryRootCommitted, and FailClosedOnConfigDrift while retaining Npm identity.
/// use std::collections::BTreeSet;
///
/// use adapter_redirect_npm::declaration::{
///     NPM_REDIRECT_IDENTIFIER, npm_redirect_member_declaration_for_settings,
/// };
/// use adapter_redirect_npm::settings::admit_npm_redirect_settings_bytes;
/// use redirect_port::declaration::{
///     RedirectBackupPolicy, RedirectScope, RedirectTargetBindingKind,
/// };
///
/// // Arrange
/// let raw = br#"{"schema_version":1,"allowed_scopes":["project"],"allowed_target_bindings":["directory_root_committed"],"workspace_root_prefix":"/workspaces/app","allowed_backup_policies":["fail_closed_on_config_drift"]}"#;
/// let settings = admit_npm_redirect_settings_bytes(raw)?;
///
/// // Act
/// let declaration = npm_redirect_member_declaration_for_settings(&settings)?;
///
/// // Assert
/// assert_eq!(declaration.identifier(), NPM_REDIRECT_IDENTIFIER);
/// assert_eq!(
///     declaration.accepted_scopes(),
///     &BTreeSet::from([RedirectScope::Project])
/// );
/// assert_eq!(
///     declaration.accepted_target_bindings(),
///     &BTreeSet::from([RedirectTargetBindingKind::DirectoryRootCommitted])
/// );
/// assert_eq!(
///     declaration.accepted_backup_policies(),
///     &BTreeSet::from([RedirectBackupPolicy::FailClosedOnConfigDrift])
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn npm_redirect_member_declaration_for_settings(
    settings: &NpmRedirectSettings,
) -> RedirectMemberDeclarationReturn {
    build_npm_member_declaration(
        settings.target_bounds().allowed_scopes().clone(),
        settings.target_bounds().allowed_target_bindings().clone(),
        settings
            .backup_and_passthrough()
            .allowed_backup_policies()
            .clone(),
    )
}

/// Validates a [`SingleUseFormDescriptor`] as a `PresenceConfirmationNonce` within `16..=128` bytes, refusing secret-backed or non-presence descriptors fail-closed (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-NPM-DECL-PRESENCE-FORM-ADMITTED, BRANCH-NPM-DECL-PRESENCE-FORM-REFUSED
/// // Contract: npm_redirect_admits_single_use_presence_form admits 16..=128 byte PresenceConfirmationNonce descriptors and refuses secret-backed forms.
/// // Arrange: a 32-byte PresenceConfirmationNonce descriptor and a secret-backed Unscoped descriptor.
/// // Act: evaluate npm_redirect_admits_single_use_presence_form on both descriptors.
/// // Assert: the 32-byte presence nonce is admitted with get() == 32 while the secret-backed form returns InvalidPresenceNonceDescriptor.
/// use adapter_redirect_npm::declaration::npm_redirect_admits_single_use_presence_form;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use redirect_port::declaration::RedirectDeclarationError;
///
/// // Arrange
/// let valid_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
///     declared_byte_length: 32,
/// };
/// let secret_backed = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::PieceGroupKey {
///         declared_byte_length: 32,
///     },
/// };
///
/// // Act
/// let admitted = npm_redirect_admits_single_use_presence_form(valid_form)?;
/// let refused = npm_redirect_admits_single_use_presence_form(secret_backed);
///
/// // Assert
/// assert_eq!(admitted.get(), 32);
/// assert_eq!(
///     refused,
///     Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor {
///         actual_descriptor: secret_backed,
///     })
/// );
/// # Ok::<(), RedirectDeclarationError>(())
/// ```
pub fn npm_redirect_admits_single_use_presence_form(
    form: SingleUseFormDescriptor,
) -> RedirectPresenceNonceLengthReturn {
    RedirectPresenceNonceLength::from_single_use_form(form)
}

/// Validates whether `scope_kind` is an admitted [`ExecutionIdempotencyScopeKind`] for `operation` on `adapter-redirect-npm` (`SI-07`, `IC-06`).
///
/// # Examples
///
/// ```
/// // Covers: SI-07, IC-06, BRANCH-NPM-DECL-EXECUTION-SCOPE-ADMITTED, BRANCH-NPM-DECL-EXECUTION-SCOPE-REFUSED
/// // Contract: npm_redirect_admits_execution_scope admits compatible (operation, scope_kind) pairs and refuses incompatible ones.
/// // Arrange: BackupAndApply with StageExecution (admitted) and FinalizeRedirect with StageExecution (refused).
/// // Act: evaluate npm_redirect_admits_execution_scope on both pairs.
/// // Assert: BackupAndApply + StageExecution returns true and FinalizeRedirect + StageExecution returns false.
/// use adapter_redirect_npm::declaration::npm_redirect_admits_execution_scope;
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use redirect_port::declaration::RedirectOperationKind;
///
/// // Arrange
/// let scope_kind = ExecutionIdempotencyScopeKind::StageExecution;
///
/// // Act
/// let apply_admitted =
///     npm_redirect_admits_execution_scope(RedirectOperationKind::BackupAndApply, scope_kind);
/// let finalize_admitted =
///     npm_redirect_admits_execution_scope(RedirectOperationKind::FinalizeRedirect, scope_kind);
///
/// // Assert
/// assert!(apply_admitted);
/// assert!(!finalize_admitted);
/// ```
#[must_use]
pub const fn npm_redirect_admits_execution_scope(
    operation: RedirectOperationKind,
    scope_kind: ExecutionIdempotencyScopeKind,
) -> bool {
    operation.admits_execution_scope(scope_kind)
}
